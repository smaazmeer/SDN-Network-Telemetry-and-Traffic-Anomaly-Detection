from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from os_ken.controller.handler import set_ev_cls
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet
from os_ken.lib.packet import ethernet
from os_ken.lib.packet import ether_types
from os_ken.lib.packet import ipv4  # My Custom Changes
from os_ken.lib.packet import tcp, udp
from os_ken.lib import hub 
import time # Customly Added
import math
import os
import csv
from prometheus_client import Gauge, Counter, start_http_server

"""SETTINGS"""
poll_interval = float(os.environ.get("POLL_INTERVAL", 5))
z_score_threshold = float(os.environ.get("Z_SCORE", 3))
max_normal_PPS = float(os.environ.get("MAX_PPS", 500))
max_strike_counts = int(os.environ.get("STRIKE_COUNTS", 3))
block_timeout = int(os.environ.get("BLOCK_TIMEOUT", 10))
block_priority = int(os.environ.get("PRIORITY", 100))
alpha = float(os.environ.get("ALPHA", 0.1))
warm_up_timeout = 10 + poll_interval # 10s is my baseline 

# Port-scan detection (destination-port entropy)
scan_entropy_threshold = float(os.environ.get("ENTROPY_THRESHOLD", 3.0))  # bits
min_scan_packets = int(os.environ.get("MIN_SCAN_PACKETS", 10))            # packets in one poll window

# New-flow-rate detection (second flood signal, EWMA + z-score on new flow rules per second per host)
min_new_flow_rate = float(os.environ.get("MIN_NEW_FLOW_RATE", 20))        # new flows per second floor

# Event log for the experiments (CSV). Leave EVENT_LOG unset to disable it.
event_log_path = os.environ.get("EVENT_LOG", "")

# Prometheus metrics endpoint (Prometheus scrapes http://localhost:<port>/metrics)
metrics_port = int(os.environ.get("METRICS_PORT", 9101))

"""METRICS (exported to Prometheus, drawn by Grafana)"""
HOST_LABELS = ['dpid', 'ip']
m_host_pps = Gauge('sdn_host_pps', 'Request packets per second sent by a host', HOST_LABELS)
m_host_z = Gauge('sdn_host_zscore', 'Z-score of the host rate against its EWMA baseline', HOST_LABELS)
m_host_mean = Gauge('sdn_host_ewma_pps', 'EWMA baseline of the host rate (packets per second)', HOST_LABELS)
m_host_warmup = Gauge('sdn_host_warmup', '1 while the host is still in warm-up, else 0', HOST_LABELS)
m_host_blocked = Gauge('sdn_host_blocked', '1 while a drop rule is active for the host, else 0', HOST_LABELS)
m_host_entropy = Gauge('sdn_host_port_entropy_bits', 'Destination-port entropy of the host in the last polling window', HOST_LABELS)
m_mitigations = Counter('sdn_mitigations_total', 'Mitigation rules installed', ['dpid', 'ip', 'reason'])
m_port_tx = Gauge('sdn_port_tx_pps', 'Transmitted packets per second on a switch port', ['dpid', 'port'])
m_port_rx = Gauge('sdn_port_rx_pps', 'Received packets per second on a switch port', ['dpid', 'port'])
m_poll = Gauge('sdn_poll_interval_seconds', 'Configured telemetry polling interval')
m_host_nf_rate = Gauge('sdn_host_new_flow_rate', 'New flow rules created per second by a host', HOST_LABELS)
m_host_nf_z = Gauge('sdn_host_new_flow_zscore', 'Z-score of the host new-flow rate against its EWMA baseline', HOST_LABELS)

class SimpleSwitch13(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch13, self).__init__(*args, **kwargs)
        
        self.mac_to_port = {}

        # custom Changes (Telemetry)
        self.datapaths = {}  # Dictionary to keep track of connected switches
        self.monitor_thread = hub.spawn(self._monitor)  # Start the background polling thread
        self.port_stats = {} ## acts as a controller memory to keep track of switch's port stats

        ## IMPLEMENTING EWMA ##
        self.ALPHA = alpha
        self.ewma_stats = {}

        ## Host Level Blocking ##
        self.flow_stats = {}
        self.host_stats = {} #(ewma_mean, ewma_var, strike_count, is_blocked)
        self.blocked = set()  # (dpid, ip) pairs that currently have a drop rule

        self.request_seen = set()
        self.port_prev = {}
        self.barrier_wait = {}  # (dpid, xid) -> (time of detection, ip, reason), used to time the rule install
        self.event_file = None
        self.event_writer = None
        if event_log_path:
            is_new = (not os.path.exists(event_log_path)) or os.path.getsize(event_log_path) == 0
            self.event_file = open(event_log_path, 'a', buffering=1, newline='')
            self.event_writer = csv.writer(self.event_file, lineterminator='\n')
            if is_new:
                self.event_writer.writerow(['epoch', 'event', 'dpid', 'ip', 'reason', 'detail'])
        self.rule_prev = {}   # (dpid, ip) -> (number of flow rules, time) for the new-flow rate
        self.nf_stats = {}    # (dpid, ip) -> EWMA state of the new-flow rate

        start_http_server(metrics_port)
        m_poll.set(poll_interval)
        self._log_event('START', 0, '', 'SETTINGS',
                        f"poll={poll_interval} z={z_score_threshold} max_pps={max_normal_PPS} strikes={max_strike_counts} "
                        f"alpha={alpha} block={block_timeout} entropy={scan_entropy_threshold} min_scan_pkts={min_scan_packets} "
                        f"min_new_flow={min_new_flow_rate}")

        print(f"SETTINGS: POLL INTERVAL = {poll_interval}, Z_SCORE THRESHOLD = {z_score_threshold}, MAX NORMAL = {max_normal_PPS}, MAX STRIKE_COUNT = {max_strike_counts}, ALPHA = {alpha}, BLOCK_TIMEOUT = {block_timeout}, ENTROPY THRESHOLD = {scan_entropy_threshold}, MIN SCAN PACKETS = {min_scan_packets}, MIN NEW FLOW RATE = {min_new_flow_rate}, METRICS PORT = {metrics_port}")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Custom Change (saving switch when it connects)
        self.datapaths[datapath.id] = datapath

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        # If you hit this you might want to increase
        # the "miss_send_length" of your switch
        if ev.msg.msg_len < ev.msg.total_len:
            self.logger.debug("packet truncated: only %s of %s bytes",
                              ev.msg.msg_len, ev.msg.total_len)
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        # Commenting out this custom print statement, it was for testing pings only
        #print(f"Packet in on switch {datapath.id}, from Port{in_port}")

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            # ignore lldp packet
            return
        dst = eth.dst
        src = eth.src

        dpid = format(datapath.id, "d").zfill(16)
        self.mac_to_port.setdefault(dpid, {})

        self.logger.debug("packet in %s %s %s %s", dpid, src, dst, in_port)

        # learn a mac address to avoid FLOOD next time.
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # install a flow to avoid packet_in next time
        # install a flow to avoid packet_in next time
        # install a flow to avoid packet_in next time
        if out_port != ofproto.OFPP_FLOOD:
            if eth.ethertype == ether_types.ETH_TYPE_IP:
                ip_pkt = pkt.get_protocols(ipv4.ipv4)[0]
                tcp_pkt = pkt.get_protocol(tcp.tcp)
                udp_pkt = pkt.get_protocol(udp.udp)

                if tcp_pkt:

                    is_syn = tcp_pkt.has_flags(tcp.TCP_SYN) and not tcp_pkt.has_flags(tcp.TCP_ACK)
                    reverse = (datapath.id, ip_pkt.dst, ip_pkt.src)
                    is_reply = (not is_syn) and (reverse in self.request_seen)

                    if is_reply:
                        match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ip_proto=6, ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst)
                    else:
                        self.request_seen.add((datapath.id, ip_pkt.src, ip_pkt.dst))
                        match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ip_proto=6, ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst, tcp_dst=tcp_pkt.dst_port)

                elif udp_pkt:
                    match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ip_proto=17, ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst, udp_dst=udp_pkt.dst_port)

                else:    
                    match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ip_proto=ip_pkt.proto, ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst)
            else:
                # --- FIX: Added eth_type=eth.ethertype so non-IP rules don't swallow IP packets ---
                match = parser.OFPMatch(in_port=in_port, eth_type=eth.ethertype, eth_dst=dst, eth_src=src)

            # verify if we have a valid buffer_id, if yes avoid to send both flow_mod & packet_out
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            else:
                self.add_flow(datapath, 1, match, actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    """ CUSTOM TELEMETRY POLLING FUNCTIONS """
    def _monitor(self):
        ### Background thread that asks switches for stats every poll_interval seconds ###
        while True:
            for dp in self.datapaths.values():
                self._request_stats(dp)
            hub.sleep(poll_interval)  # Wait poll_interval seconds before asking again

    def _log_event(self, event, dpid, ip, reason, detail=""):
        ### Appends one line to the experiment event log (epoch seconds, so it lines up with the run script's marks) ###
        if self.event_writer is not None:
            self.event_writer.writerow([f"{time.time():.6f}", event, dpid, ip, reason, detail])

    def _block_host(self, datapath, ip, reason, detail=""):
        ### One place that installs the drop rule, used by the flood, scan and new-flow detectors ###
        key = (datapath.id, ip)
        if key in self.blocked:
            return  # already has a drop rule, don't install it twice
        t_detect = time.time()
        self._log_event('DETECT', datapath.id, ip, reason, detail)
        self.blocked.add(key)
        if key in self.host_stats:
            self.host_stats[key]['is_blocked'] = True
        m_host_blocked.labels(str(datapath.id), ip).set(1)
        m_mitigations.labels(str(datapath.id), ip, reason).inc()

        print(f"\n[!!!] MITIGATION TRIGGERED [!!!]")
        print(f"{reason}: blocked IP {ip} on Switch {datapath.id} for {block_timeout} seconds!")

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=block_priority,
            match=match,
            instructions=inst,
            hard_timeout=block_timeout
        )
        datapath.send_msg(mod)
        # A barrier request is answered only after the switch has processed the flow-mod, so the reply time
        # tells us when the drop rule is really in place (mitigation time).
        barrier = parser.OFPBarrierRequest(datapath)
        datapath.send_msg(barrier)
        self.barrier_wait[(datapath.id, barrier.xid)] = (t_detect, ip, reason)
        hub.spawn(self._unblock_host, key, block_timeout)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        item = self.barrier_wait.pop((dpid, ev.msg.xid), None)
        if item is not None:
            t_detect, ip, reason = item
            self._log_event('INSTALLED', dpid, ip, reason, f"mitigation_ms={(time.time() - t_detect) * 1000:.2f}")

    def _unblock_host(self, key, delay):
        hub.sleep(delay)
        self._log_event('UNBLOCK', key[0], key[1], 'EXPIRED')
        self.blocked.discard(key)
        if key in self.host_stats:
            self.host_stats[key]['is_blocked'] = False
        m_host_blocked.labels(str(key[0]), key[1]).set(0)
        print(f"[*] MEMORY RESET: IP {key[1]} block expired. Monitoring resumed.")

    def _ewma_check(self, st, value, floor, warming):
        ### EWMA + z-score on one value. Returns (z_score, is_anomaly). Same maths as the packet-rate detector. ###
        diff = value - st['mean']
        std_dev = max(math.sqrt(st['var']), 0.1)
        z_score = diff / std_dev
        if (not warming) and z_score > z_score_threshold and value > floor:
            st['strikes'] += 1           # anomaly: baseline is NOT updated
            return z_score, True
        st['strikes'] = 0
        st['mean'] = st['mean'] + self.ALPHA * diff
        st['var'] = (1 - self.ALPHA) * (st['var'] + self.ALPHA * (diff ** 2))
        return z_score, False

    def _calculate_entropy(self, port_counts):
        total = 0
        for count in port_counts.values():
            total += count

        if total == 0:
            return 0.0

        entropy = 0
        for port, count in port_counts.items():
            if count == 0:
                continue
            p = count/total
            entropy += -p * math.log2(p)

        return entropy
        

    def _request_stats(self, datapath):
        ### Send the actual OpenFlow request messages to the switch ###
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Ask for flow rules statistics
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

        # Ask for port statistics
        req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        body = ev.msg.body
        datapath = ev.msg.datapath
        dpid = datapath.id
        current_time = time.time()
        
        flows = [flow for flow in body if flow.priority == 1]
        
        # Part A: total packets per source IP (feeds the flood detector)
        ip_totals = {}
        for stat in flows:
            attacker_ip = stat.match.get('ipv4_src')

            if attacker_ip is None:
                continue
            # A TCP rule with no destination port is a REPLY rule (victim -> attacker).
            # Replies are not flood traffic, so they are not counted towards the host's rate.
            if stat.match.get('ip_proto') == 6 and stat.match.get('tcp_dst') is None:
                continue
            ip_totals[attacker_ip] = ip_totals.get(attacker_ip, 0) + stat.packet_count

        # Part B: NEW packets per destination port, per source IP (feeds the scan detector)
        per_src = {}
        for stat in flows:
            src = stat.match.get('ipv4_src')
            port = stat.match.get('tcp_dst')
            if src is None or port is None:
                continue

            key = (dpid, src, port)
            adjusted_packet_count = stat.packet_count + 1   # +1 = the packet that created the rule
            delta = adjusted_packet_count - self.port_prev.get(key, 0)
            self.port_prev[key] = adjusted_packet_count

            if delta > 0:
                per_src.setdefault(src, {})[port] = delta

        for src, port_counts in per_src.items():
            entropy = self._calculate_entropy(port_counts)
            total_pkts = sum(port_counts.values())
            print(f"[ENTROPY] sw{dpid} {src} | ports: {len(port_counts)} | packets: {total_pkts} | Entropy = {entropy:.2f} bits")
            m_host_entropy.labels(str(dpid), src).set(entropy)

            if entropy > scan_entropy_threshold and total_pkts >= min_scan_packets:
                self._block_host(datapath, src, "PORT SCAN", f"entropy={entropy:.2f} ports={len(port_counts)} packets={total_pkts}")

        # hosts with no new port data in this window: reset their entropy so old values don't linger on the graph
        for ip in ip_totals:
            if ip not in per_src:
                m_host_entropy.labels(str(dpid), ip).set(0)

        # Part C: NEW-FLOW RATE per source IP (new flow rules per second, EWMA + z-score)
        rule_counts = {}
        for stat in flows:
            src = stat.match.get('ipv4_src')
            if src is not None:
                rule_counts[src] = rule_counts.get(src, 0) + 1

        for src, count in rule_counts.items():
            key = (dpid, src)
            prev = self.rule_prev.get(key)
            if prev is None:
                self.rule_prev[key] = (count, current_time)   # first sighting: nothing to compare with yet
                continue
            prev_count, prev_time = prev
            dt = current_time - prev_time
            if dt <= 0.1:
                continue
            self.rule_prev[key] = (count, current_time)
            new_flows = count - prev_count
            if new_flows < 0:
                continue                                       # rules were removed, skip this sample

            rate = new_flows / dt
            m_host_nf_rate.labels(str(dpid), src).set(rate)

            if key in self.blocked:
                m_host_nf_z.labels(str(dpid), src).set(0)
                continue

            st = self.nf_stats.get(key)
            if st is None:
                self.nf_stats[key] = {'first_seen': current_time, 'mean': rate, 'var': 0.0, 'strikes': 0}
                continue

            warming = (current_time - st['first_seen']) <= warm_up_timeout
            z, anomaly = self._ewma_check(st, rate, min_new_flow_rate, warming)
            m_host_nf_z.labels(str(dpid), src).set(z)
            if rate > 0:
                print(f"[NEW-FLOWS] sw{dpid} {src} | {rate:.1f}/s | z = {z:.2f} | strikes {st['strikes']}/{max_strike_counts}")
            if st['strikes'] >= max_strike_counts:
                self._block_host(datapath, src, "NEW-FLOW FLOOD", f"rate={rate:.1f}/s z={z:.1f}")

        # Dashboard Header for Flows
        print(f"\n" + "="*65)
        print(f"   [SWITCH {dpid}] HOST TRAFFIC & DDOS ANOMALY TRACKER")
        print("="*65)
        print(f"{'Source IP':<15} | {'Speed (PPS)':<12} | {'Z-Score':<8} | {'Status':<15}")
        print("-" * 65)

        for attacker_ip, total_packets in ip_totals.items():
            key = (dpid, attacker_ip)
            
            if key in self.flow_stats:
                prev_packets, prev_time = self.flow_stats[key]
                time_diff = current_time - prev_time

                if time_diff > 0.1:
                    pps = (total_packets - prev_packets) / time_diff
                    self.flow_stats[key] = (total_packets, current_time)

                    if key not in self.host_stats:
                        self.host_stats[key] = {
                            'first_seen' : current_time,
                            'ewma_mean' : pps,
                            'ewma_var' : 0.0,
                            'strike_count' : 0,
                            'warm_up' : True,
                            'is_blocked' : key in self.blocked
                        }
                        
                        continue

                    if current_time - self.host_stats[key]['first_seen'] > warm_up_timeout:
                        self.host_stats[key]['warm_up'] = False

                    # If already blocked, show that on the dashboard
                    if self.host_stats[key]['is_blocked']:
                        print(f"{attacker_ip:<15} | {pps:<12.2f} | {'-':<8} | [BLOCKED]")
                        m_host_pps.labels(str(dpid), attacker_ip).set(pps)
                        m_host_z.labels(str(dpid), attacker_ip).set(0)
                        continue
                        
                    old_ewma_mean = self.host_stats[key]['ewma_mean']
                    old_ewma_var = self.host_stats[key]['ewma_var']
                    old_strike_count = self.host_stats[key]['strike_count']
                    diff = pps - old_ewma_mean
                    
                    new_ewma_mean = old_ewma_mean + (self.ALPHA * diff)
                    new_ewma_var = (1 - self.ALPHA) * (old_ewma_var + (self.ALPHA * (diff**2)))
                    
                    if new_ewma_var < 0:
                        new_ewma_var = 0.0
                        
                    std_dev = math.sqrt(old_ewma_var)
                    if std_dev < 0.1:
                        std_dev = 0.1

                    z_score = (pps - old_ewma_mean) / std_dev
                    if z_score > z_score_threshold and pps > max_normal_PPS and not self.host_stats[key]['warm_up']:
                        old_strike_count += 1
                        self.host_stats[key]['strike_count'] = old_strike_count
                    else:
                        old_strike_count = 0
                        self.host_stats[key]['strike_count'] = old_strike_count
                        self.host_stats[key]['ewma_mean'] = new_ewma_mean
                        self.host_stats[key]['ewma_var'] = new_ewma_var

                    # Determine visual status for terminal
                    if self.host_stats[key]['warm_up']:
                        status = "WARM UP"
                    elif old_strike_count > 0:
                        status = f"WARN ({old_strike_count}/{max_strike_counts})"
                    else:
                        status = "NORMAL"

                    # Print table row
                    print(f"{attacker_ip:<15} | {pps:<12.2f} | {z_score:<8.2f} | {status}")
                    if old_strike_count == 1:
                        self._log_event('WARN', dpid, attacker_ip, 'FLOOD', f"pps={pps:.1f} z={z_score:.1f}")
                    m_host_pps.labels(str(dpid), attacker_ip).set(pps)
                    m_host_z.labels(str(dpid), attacker_ip).set(z_score)
                    m_host_mean.labels(str(dpid), attacker_ip).set(self.host_stats[key]['ewma_mean'])
                    m_host_warmup.labels(str(dpid), attacker_ip).set(1 if self.host_stats[key]['warm_up'] else 0)

                    if self.host_stats[key]['strike_count'] >= max_strike_counts:
                        self._block_host(datapath, attacker_ip, "FLOOD", f"pps={pps:.1f} z={z_score:.1f} strikes={old_strike_count}")

            else:
                self.flow_stats[key] = (total_packets, current_time)
            
    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev):
        body = ev.msg.body
        dpid = ev.msg.datapath.id
        current_time = time.time()
        
        # Dashboard Header for Ports
        print(f"\n" + "="*50)
        print(f"   [SWITCH {dpid}] PHYSICAL PORT STATISTICS")
        print("="*50)
        print(f"{'Port':<8} | {'TX (PPS)':<15} | {'RX (PPS)':<15}")
        print("-" * 50)
        
        for stat in sorted(body, key=lambda port: port.port_no):
            if stat.port_no < 4000000000: 
                key = (dpid, stat.port_no)
                
                if key in self.port_stats:
                    prev_tx, prev_rx, prev_time = self.port_stats[key]
                    time_diff = current_time - prev_time
                    
                    if time_diff > 0.1:
                        tx_pps = (stat.tx_packets - prev_tx) / time_diff
                        rx_pps = (stat.rx_packets - prev_rx) / time_diff
                        self.port_stats[key] = (stat.tx_packets, stat.rx_packets, current_time)

                        if key not in self.ewma_stats: 
                            self.ewma_stats[key] = (tx_pps, rx_pps) 

                        old_tx_ewma, old_rx_ewma = self.ewma_stats[key]
                        new_tx_ewma = (self.ALPHA * tx_pps) + ((1 - self.ALPHA) * old_tx_ewma)
                        new_rx_ewma = (self.ALPHA * rx_pps) + ((1 - self.ALPHA) * old_rx_ewma)

                        self.ewma_stats[key] = (new_tx_ewma, new_rx_ewma)
                        
                        # Print table row
                        print(f"{stat.port_no:<8} | {tx_pps:<15.2f} | {rx_pps:<15.2f}")
                        m_port_tx.labels(str(dpid), str(stat.port_no)).set(tx_pps)
                        m_port_rx.labels(str(dpid), str(stat.port_no)).set(rx_pps)
                else:
                    self.port_stats[key] = (stat.tx_packets, stat.rx_packets, current_time)