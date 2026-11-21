from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from os_ken.controller.handler import set_ev_cls
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet
from os_ken.lib.packet import ethernet
from os_ken.lib.packet import ether_types
from os_ken.lib.packet import ipv4  # My Custom Changes
from os_ken.lib import hub 
import time # Customly Added
import math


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
        self.ALPHA = 0.1
        self.ewma_stats = {}

        ## Host Level Blocking ##
        self.flow_stats = {}
        self.host_stats = {} #(ewma_mean, ewma_var, strike_count, is_blocked)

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

        self.logger.info("packet in %s %s %s %s", dpid, src, dst, in_port)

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
                # You MUST include eth_type=0x0800 when matching IPv4 fields
                match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst)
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
        ### Background thread that asks switches for stats every 5 seconds ###
        while True:
            for dp in self.datapaths.values():
                self._request_stats(dp)
            hub.sleep(5)  # Wait 5 seconds before asking again

    def _unblock_host(self, key, delay):
        hub.sleep(delay)
        if key in self.host_stats:
            self.host_stats[key]['is_blocked'] = False
            self.host_stats[key]['delay'] = 0
            print(f"[*] MEMORY RESET: MAC {key[1]} block expired. Monitoring resumed.")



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
        dpid = ev.msg.datapath.id
        current_time = time.time()
        print(f"\n--- Flow Stats for Switch {dpid} ---")
        
        flows = [flow for flow in body if flow.priority == 1]
        
        # Step 1: Aggregate all packets for each Source IP across multiple flows
        ip_totals = {}
        for stat in flows:
            attacker_ip = stat.match.get('ipv4_src')
            if attacker_ip is None:
                continue
                
            if attacker_ip not in ip_totals:
                ip_totals[attacker_ip] = 0
            ip_totals[attacker_ip] += stat.packet_count
            
            # Print individual flow details
            print(f"Port {stat.match.get('in_port')} -> IP {stat.match.get('ipv4_dst')} | "
                  f"Packets: {stat.packet_count} | Bytes: {stat.byte_count}")

        # Step 2: Calculate PPS and run DDoS detection on the aggregated totals
        for attacker_ip, total_packets in ip_totals.items():
            key = (dpid, attacker_ip)
            
            if key in self.flow_stats:
                prev_packets, prev_time = self.flow_stats[key]
                time_diff = current_time - prev_time

                if time_diff >= 1.0:
                    pps = (total_packets - prev_packets) / time_diff

                    if key not in self.host_stats:
                        self.host_stats[key] = {
                            'ewma_mean' : pps,
                            'ewma_var' : 0.0,
                            'strike_count' : 0,
                            'is_blocked' : False
                        }
                        # Save history and skip to next poll to establish baseline
                        self.flow_stats[key] = (total_packets, current_time)
                        continue

                    if self.host_stats[key]['is_blocked']:
                        self.flow_stats[key] = (total_packets, current_time)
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
                    if z_score > 3 and pps > 500:
                        old_strike_count += 1
                        self.host_stats[key]['strike_count'] = old_strike_count
                    else:
                        old_strike_count = 0
                        self.host_stats[key]['strike_count'] = old_strike_count
                        self.host_stats[key]['ewma_mean'] = new_ewma_mean
                        self.host_stats[key]['ewma_var'] = new_ewma_var

                    print(f"   [IP {attacker_ip}] Speed: {pps:.2f} | Z-Score: {z_score:.2f}")

                    if self.host_stats[key]['strike_count'] >= 3:
                        print(f"\n[!!!] DDOS ATTACK DETECTED ON SWITCH {dpid} FROM IP {attacker_ip} [!!!]")
                        print(f"Normal Speed: {new_ewma_mean:.2f} PPS | Attack Speed: {pps:.2f} PPS\n")

                        self.host_stats[key]['is_blocked'] = True
                        datapath = ev.msg.datapath
                        ofproto = datapath.ofproto
                        parser = datapath.ofproto_parser

                        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=attacker_ip)
                        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]
                        
                        mod = parser.OFPFlowMod(
                            datapath=datapath, 
                            priority=100, 
                            match=match, 
                            instructions=inst, 
                            hard_timeout=10
                        )
                        datapath.send_msg(mod)
                        print(f"[*] MITIGATION TRIGGERED: Blocked IP {attacker_ip} for 10 seconds!\n")

                        hub.spawn(self._unblock_host, key, 10)

            # Update the previous packet count for the next cycle
            self.flow_stats[key] = (total_packets, current_time)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev):
        body = ev.msg.body
        dpid = ev.msg.datapath.id
        current_time = time.time()
        
        print(f"\n--- Port Speed (PPS) for Switch {dpid} ---")
        
        for stat in sorted(body, key=lambda port: port.port_no):
            if stat.port_no < 4000000000: 
                key = (dpid, stat.port_no)
                
                # 1. If we have seen this port before, calculate the speed!
                if key in self.port_stats:
                    prev_tx, prev_rx, prev_time = self.port_stats[key]
                    time_diff = current_time - prev_time
                    
                    if time_diff > 0:
                        tx_pps = (stat.tx_packets - prev_tx) / time_diff
                        rx_pps = (stat.rx_packets - prev_rx) / time_diff

                        if key not in self.ewma_stats: 
                            self.ewma_stats[key] = (tx_pps, rx_pps)  ## if this is first time, current speed = baseline

                        # Calculate the new blended baseline
                        old_tx_ewma, old_rx_ewma = self.ewma_stats[key]
                        new_tx_ewma = (self.ALPHA * tx_pps) + ((1 - self.ALPHA) * old_tx_ewma)
                        new_rx_ewma = (self.ALPHA * rx_pps) + ((1 - self.ALPHA) * old_rx_ewma)

                        self.ewma_stats[key] = (new_tx_ewma, new_rx_ewma)
                        print(f"Port {stat.port_no} | TX: {tx_pps:.2f} PPS (Avg: {new_tx_ewma:.2f}) | RX: {rx_pps:.2f} PPS (Avg: {new_rx_ewma:.2f})")

                        """ COMMENTING OUT --- Port level Traffic Blocker"""
                
                # 2. Save the current stats into memory for the NEXT loop
                self.port_stats[key] = (stat.tx_packets, stat.rx_packets, current_time)