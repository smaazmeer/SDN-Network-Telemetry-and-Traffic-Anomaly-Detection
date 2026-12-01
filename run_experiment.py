import argparse
import csv
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mininet.log import setLogLevel, info          # noqa: E402
from proposal_topo import build_net, ATTACKER_IP, VICTIM_IP, BENIGN_1, BENIGN_2   # noqa: E402

OPENFLOW_PORT = 6653


def port_open(port, host="127.0.0.1"):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


class CpuSampler(threading.Thread):
    """Samples the controller's CPU use once a second from /proc (percent of one core)."""

    def __init__(self, pid, path):
        super().__init__(daemon=True)
        self.pid = pid
        self.path = path
        self.stop_event = threading.Event()

    def _ticks(self):
        try:
            with open(f"/proc/{self.pid}/stat") as f:
                data = f.read()
            rest = data.rsplit(")", 1)[1].split()
            return int(rest[11]) + int(rest[12])          # utime + stime
        except (OSError, IndexError, ValueError):
            return None

    def run(self):
        tck = os.sysconf("SC_CLK_TCK")
        with open(self.path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["epoch", "cpu_percent"])
            prev_t, prev_ticks = time.time(), self._ticks()
            while not self.stop_event.wait(1.0):
                now, ticks = time.time(), self._ticks()
                if ticks is None or prev_ticks is None:
                    break
                pct = 100.0 * (ticks - prev_ticks) / tck / (now - prev_t)
                w.writerow([f"{now:.3f}", f"{pct:.2f}"])
                f.flush()
                prev_t, prev_ticks = now, ticks


def main():
    ap = argparse.ArgumentParser(description="Run one Project 27 experiment")
    ap.add_argument("--poll", type=float, required=True, help="telemetry polling interval in seconds (condition)")
    ap.add_argument("--run", type=int, required=True, help="run number for this condition (1, 2, 3, ...)")
    ap.add_argument("--out", default="results", help="results folder")
    ap.add_argument("--controller", default="telemetry_controller(FINAL).py", help="controller file")
    ap.add_argument("--osken", default="ryu-venv/bin/osken-manager", help="path to the osken-manager command in your venv")
    ap.add_argument("--metrics-port", type=int, default=9101)
    ap.add_argument("--block", type=int, default=10, help="BLOCK_TIMEOUT used by the controller (seconds)")
    ap.add_argument("--normal", type=int, default=30, help="length of the normal-traffic window (seconds)")
    ap.add_argument("--attack", type=int, default=20, help="length of each flood (seconds)")
    ap.add_argument("--tail", type=int, default=15, help="normal traffic after the last attack (seconds)")
    a = ap.parse_args()

    if os.geteuid() != 0:
        sys.exit("Run this with sudo (Mininet needs root).")
    if not shutil.which("tshark"):
        sys.exit("tshark not found. Install it with: sudo apt install tshark")
    for tool in ("hping3", "nmap", "ping"):
        if not shutil.which(tool):
            sys.exit(f"{tool} not found, install it first.")
    osken = os.path.abspath(a.osken)
    controller = os.path.abspath(a.controller)
    if not os.path.exists(osken):
        sys.exit(f"osken-manager not found at {osken} (use --osken to point at it)")
    if not os.path.exists(controller):
        sys.exit(f"controller file not found at {controller}")
    if port_open(OPENFLOW_PORT) or port_open(a.metrics_port):
        sys.exit("A controller is already running (port 6653 or the metrics port is busy). Stop it first.")

    setLogLevel("info")
    outdir = os.path.abspath(os.path.join(a.out, f"poll{a.poll:g}_run{a.run}"))
    os.makedirs(outdir, exist_ok=True)
    events_path = os.path.join(outdir, "events.csv")
    for fname in ("events.csv", "marks.csv", "cpu.csv", "controlplane.pcapng", "meta.json"):
        fp = os.path.join(outdir, fname)
        if os.path.exists(fp):
            os.remove(fp)

    subprocess.run(["mn", "-c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    env = dict(os.environ, POLL_INTERVAL=str(a.poll), EVENT_LOG=events_path,
               METRICS_PORT=str(a.metrics_port), BLOCK_TIMEOUT=str(a.block))

    tshark = ctl = sampler = net = None
    pcap_tmp = None
    bg = []
    marks = []
    t_run_start = time.time()
    try:
        # 1. capture the OpenFlow channel (controller <-> switches run over loopback)
        # tshark drops its root privileges after it starts, and the unprivileged user it switches to cannot write into
        # your home folder. So the capture goes to a world-writable temporary file and is copied into the results
        # folder when the run ends.
        pcap = os.path.join(outdir, "controlplane.pcapng")
        pcap_tmp = f"/tmp/p27_capture_{os.getpid()}.pcapng"
        open(pcap_tmp, "w").close()
        os.chmod(pcap_tmp, 0o666)
        tshark = subprocess.Popen(["tshark", "-i", "lo", "-f", f"tcp port {OPENFLOW_PORT}", "-w", pcap_tmp, "-q"],
                                  stdout=subprocess.DEVNULL, stderr=open(os.path.join(outdir, "tshark.log"), "w"))
        time.sleep(3)

        # 2. controller
        ctl_log = open(os.path.join(outdir, "controller.log"), "w")
        ctl = subprocess.Popen([osken, controller], env=env, stdout=ctl_log, stderr=subprocess.STDOUT)
        for _ in range(60):
            if port_open(OPENFLOW_PORT) and port_open(a.metrics_port):
                break
            if ctl.poll() is not None:
                sys.exit("The controller exited at start-up, see controller.log in the results folder.")
            time.sleep(0.5)
        else:
            sys.exit("The controller did not start listening in time.")
        sampler = CpuSampler(ctl.pid, os.path.join(outdir, "cpu.csv"))
        sampler.start()

        # 3. topology
        net = build_net()
        net.start()
        net.waitConnected(timeout=30)
        time.sleep(3)
        h1, h2, h3, h4 = net.get("h1", "h2", "h3", "h4")

        # 4. benign background traffic. h4 also sends a little normal traffic so that the controller learns a
        #    baseline for it during warm-up (a host that floods from its very first packet is learned as normal,
        #    see limitation 8).
        def background(host, target, interval, name):
            fh = open(os.path.join(outdir, f"ping_{name}.txt"), "w")
            bg.append((host.popen(["ping", "-i", str(interval), target], stdout=fh, stderr=subprocess.STDOUT), fh))

        background(h1, VICTIM_IP, 0.2, "h1_to_h3")
        background(h2, BENIGN_1, 0.5, "h2_to_h1")
        background(h4, VICTIM_IP, 0.5, "h4_to_h3")

        warmup = 10 + a.poll + 20
        info(f"*** warm-up: {warmup:.0f} s of normal traffic\n")
        time.sleep(warmup)

        def mark(phase, start, end, cmd=""):
            marks.append([phase, ATTACKER_IP, VICTIM_IP, f"{start:.6f}", f"{end:.6f}", cmd])

        recovery = max(20, a.block + 2 * a.poll + 5)

        info(f"*** normal-traffic window: {a.normal} s\n")
        t0 = time.time()
        time.sleep(a.normal)
        mark("normal", t0, time.time())

        attacks = [
            ("syn_flood", f"timeout {a.attack} hping3 -S --flood -p 80 {VICTIM_IP} >/dev/null 2>&1; true"),
            ("udp_flood", f"timeout {a.attack} hping3 --udp --flood -p 80 {VICTIM_IP} >/dev/null 2>&1; true"),
            ("scan", f"nmap -n -sS -p 1-100 {VICTIM_IP} >/dev/null 2>&1; true"),
        ]
        for name, cmd in attacks:
            info(f"*** attack: {name}\n")
            start = time.time()            # recorded immediately before the attack is launched
            h4.cmd(cmd)
            end = time.time()
            mark(name, start, end, cmd)
            h4.cmd("pkill -f hping3; true")
            info(f"*** recovery: {recovery} s\n")
            time.sleep(recovery)

        info(f"*** normal-traffic tail: {a.tail} s\n")
        t0 = time.time()
        time.sleep(a.tail)
        mark("tail", t0, time.time())

    finally:
        for proc, fh in bg:
            proc.terminate()
            fh.close()
        if net is not None:
            net.stop()
        if sampler is not None:
            sampler.stop_event.set()
            sampler.join(timeout=3)
        if ctl is not None:
            ctl.send_signal(signal.SIGINT)
            try:
                ctl.wait(timeout=8)
            except subprocess.TimeoutExpired:
                ctl.kill()
        time.sleep(1)
        if tshark is not None:
            tshark.terminate()
            try:
                tshark.wait(timeout=8)
            except subprocess.TimeoutExpired:
                tshark.kill()

        if pcap_tmp and os.path.exists(pcap_tmp):
            if os.path.getsize(pcap_tmp) > 0:
                shutil.copyfile(pcap_tmp, os.path.join(outdir, "controlplane.pcapng"))
            else:
                print("WARNING: the packet capture is empty, check tshark.log in the results folder")
            os.remove(pcap_tmp)

        if marks:
            with open(os.path.join(outdir, "marks.csv"), "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["phase", "attacker_ip", "victim_ip", "start_epoch", "end_epoch", "command"])
                w.writerows(marks)
        with open(os.path.join(outdir, "meta.json"), "w") as f:
            json.dump({"poll_interval": a.poll, "run": a.run, "block_timeout": a.block,
                       "attacker_ip": ATTACKER_IP, "victim_ip": VICTIM_IP, "benign_ips": [BENIGN_1, BENIGN_2],
                       "run_started": t_run_start, "run_ended": time.time()}, f, indent=2)

        # give the results back to the user who ran sudo
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid:
            for root, dirs, files in os.walk(outdir):
                for name in dirs + files:
                    try:
                        os.chown(os.path.join(root, name), int(uid), int(gid))
                    except OSError:
                        pass
            os.chown(outdir, int(uid), int(gid))

    info(f"*** done, results in {outdir}\n")


if __name__ == "__main__":
    main()