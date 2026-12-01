import csv
import bisect
import glob
import json
import os
import shutil
import statistics
import struct
import subprocess
import sys

struct_error = struct.error

ATTACKS = ["syn_flood", "udp_flood", "scan"]
PHASES = ["normal"] + ATTACKS
ATTACK_LABEL = {"syn_flood": "SYN flood", "udp_flood": "UDP flood", "scan": "Port scan", "normal": "Normal traffic"}


def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def detail_value(detail, key):
    for part in (detail or "").split():
        if part.startswith(key + "="):
            try:
                return float(part.split("=", 1)[1])
            except ValueError:
                return None
    return None


class CaptureIndex:
    """Packet times and frame lengths from the capture, with prefix sums so that the bytes in any time window
    are found in O(log n)."""

    def __init__(self, times, lengths):
        order = sorted(range(len(times)), key=times.__getitem__)
        self.t = [times[i] for i in order]
        self.prefix = [0]
        total = 0
        for i in order:
            total += lengths[i]
            self.prefix.append(total)

    def frame_bytes(self, a, b):
        i = bisect.bisect_left(self.t, a)
        j = bisect.bisect_right(self.t, b)
        return self.prefix[j] - self.prefix[i]


def read_capture(path):
    """Reads packet timestamps and original frame lengths straight from a pcapng (or classic pcap) file.
    No dissection is done, so even captures with millions of OpenFlow packet-in messages are read in seconds."""
    import mmap
    import struct
    times, lengths = [], []
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    size = len(mm)
    magic = mm[0:4]

    if magic == b"\x0a\x0d\x0d\x0a":                                   # pcapng
        endian = "<" if mm[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        hdr = struct.Struct(endian + "II")
        epb = struct.Struct(endian + "IIIII")
        resol = {}                                                        # interface id -> seconds per tick
        iface_count = 0
        pos = 0
        while pos + 12 <= size:
            btype, blen = hdr.unpack_from(mm, pos)
            if blen < 12 or pos + blen > size:
                break
            if btype == 6:                                                # enhanced packet block
                iface, ts_hi, ts_lo, cap_len, orig_len = epb.unpack_from(mm, pos + 8)
                times.append(((ts_hi << 32) | ts_lo) * resol.get(iface, 1e-6))
                lengths.append(orig_len)
            elif btype == 1:                                              # interface description block
                tick = 1e-6
                opt = pos + 16
                end_opts = pos + blen - 4
                while opt + 4 <= end_opts:
                    code, olen = struct.unpack_from(endian + "HH", mm, opt)
                    if code == 0:
                        break
                    if code == 9 and olen >= 1:                           # if_tsresol
                        v = mm[opt + 4]
                        tick = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                    opt += 4 + ((olen + 3) & ~3)
                resol[iface_count] = tick
                iface_count += 1
            pos += blen
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):   # classic pcap
        little = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        rec = struct.Struct(("<" if little else ">") + "IIII")
        pos = 24
        while pos + 16 <= size:
            sec, frac, cap_len, orig_len = rec.unpack_from(mm, pos)
            times.append(sec + frac * (1e-9 if nano else 1e-6))
            lengths.append(orig_len)
            pos += 16 + cap_len
    else:
        raise ValueError("not a pcap or pcapng file")
    mm.close()
    return times, lengths


def slice_pcapng(path, a, b, out_path):
    """Copies only the packets with a <= time <= b into a new, small pcapng (no dissection, pure copying)."""
    import mmap
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    if mm[0:4] != b"\x0a\x0d\x0d\x0a":
        mm.close()
        raise ValueError("slicing needs a pcapng file")
    endian = "<" if mm[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    hdr = struct.Struct(endian + "II")
    epb = struct.Struct(endian + "IIIII")
    resol, iface_count, pos, size = {}, 0, 0, len(mm)
    head, keep = [], []
    while pos + 12 <= size:
        btype, blen = hdr.unpack_from(mm, pos)
        if blen < 12 or pos + blen > size:
            break
        if btype == 0x0A0D0D0A:
            head.append(bytes(mm[pos:pos + blen]))
        elif btype == 1:
            head.append(bytes(mm[pos:pos + blen]))
            tick, opt, end_opts = 1e-6, pos + 16, pos + blen - 4
            while opt + 4 <= end_opts:
                code, olen = struct.unpack_from(endian + "HH", mm, opt)
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = mm[opt + 4]
                    tick = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                opt += 4 + ((olen + 3) & ~3)
            resol[iface_count] = tick
            iface_count += 1
        elif btype == 6:
            iface, ts_hi, ts_lo, _cap, _orig = epb.unpack_from(mm, pos + 8)
            ts = ((ts_hi << 32) | ts_lo) * resol.get(iface, 1e-6)
            if a <= ts <= b:
                keep.append(bytes(mm[pos:pos + blen]))
        pos += blen
    mm.close()
    with open(out_path, "wb") as f:
        for blk in head + keep:
            f.write(blk)
    return len(keep)


def openflow_stats_bytes(pcap, a, b):
    """Bytes of OpenFlow statistics messages (multipart request/reply, types 18 and 19) in [a, b].
    Only used for the normal-traffic window of runs whose controller did not log its statistics messages: the window
    is cut out of the capture first, so tshark only has to dissect a few thousand packets."""
    if not shutil.which("tshark"):
        return None
    tmp = pcap + f".slice_{os.getpid()}.pcapng"
    try:
        slice_pcapng(pcap, a, b, tmp)
        out = subprocess.run(["tshark", "-n", "-r", tmp, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a",
                              "-E", "aggregator=,", "-e", "openflow_v4.type", "-e", "openflow_v4.length"],
                             capture_output=True, text=True, timeout=600).stdout
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    total = 0
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        types = [int(x) for x in parts[0].split(",") if x.strip().isdigit()]
        lens = [int(x) for x in parts[1].split(",") if x.strip().isdigit()]
        if len(types) == len(lens):
            total += sum(l for t, l in zip(types, lens) if t in (18, 19))
    return total


def analyse_run(run_dir):
    meta_path = os.path.join(run_dir, "meta.json")
    if not os.path.exists(meta_path):
        return None
    meta = json.load(open(meta_path))
    poll = float(meta["poll_interval"])
    attacker = meta["attacker_ip"]

    marks = {m["phase"]: (float(m["start_epoch"]), float(m["end_epoch"])) for m in read_csv(os.path.join(run_dir, "marks.csv"))}
    events = read_csv(os.path.join(run_dir, "events.csv"))
    for e in events:
        e["epoch"] = float(e["epoch"])
    detects = [e for e in events if e["event"] == "DETECT"]
    installs = [e for e in events if e["event"] == "INSTALLED"]
    cpu = [(float(r["epoch"]), float(r["cpu_percent"])) for r in read_csv(os.path.join(run_dir, "cpu.csv"))]
    pcap = os.path.join(run_dir, "controlplane.pcapng")
    cap = None
    if os.path.exists(pcap) and os.path.getsize(pcap) > 0:
        print(f"  reading {os.path.basename(run_dir)}/controlplane.pcapng ...", flush=True)
        try:
            cap = CaptureIndex(*read_capture(pcap))
        except (OSError, ValueError, struct_error) as exc:
            print(f"  could not read the capture ({exc}), overhead columns will be empty")
    stats_msgs = [(e["epoch"], int(e["detail"])) for e in events if e["event"] == "STATSMSG" and e["detail"].isdigit()]
    stats_t = [t for t, _ in stats_msgs]
    stats_prefix = [0]
    for _, b in stats_msgs:
        stats_prefix.append(stats_prefix[-1] + b)

    margin = 3 * poll + 10
    rows = []

    # detection delay and mitigation time
    for phase in ATTACKS:
        if phase not in marks:
            continue
        s, e = marks[phase]
        cands = [d for d in detects if d["ip"] == attacker and s <= d["epoch"] <= e + margin]
        row = {"run_dir": os.path.basename(run_dir), "poll": poll, "run": meta["run"], "phase": phase,
               "detection_delay_s": None, "mitigation_ms": None, "detected": 0, "reason": ""}
        if cands:
            first = min(cands, key=lambda d: d["epoch"])
            row["detected"] = 1
            row["detection_delay_s"] = first["epoch"] - s
            row["reason"] = first["reason"]
            inst = [i for i in installs if i["dpid"] == first["dpid"] and i["ip"] == attacker and i["epoch"] >= first["epoch"]]
            if inst:
                row["mitigation_ms"] = detail_value(min(inst, key=lambda i: i["epoch"])["detail"], "mitigation_ms")
        rows.append(row)

    # false positives
    windows = [(marks[p][0], marks[p][1] + margin) for p in ATTACKS if p in marks]
    fp = [d for d in detects
          if d["ip"] != attacker or not any(a <= d["epoch"] <= b for a, b in windows)]
    eval_start = marks["normal"][0] if "normal" in marks else None
    eval_end = max([v[1] for v in marks.values()]) if marks else None
    fp_per_min = None
    if eval_start is not None and eval_end is not None and eval_end > eval_start:
        fp_per_min = len(fp) / ((eval_end - eval_start) / 60.0)
    rows.append({"run_dir": os.path.basename(run_dir), "poll": poll, "run": meta["run"], "phase": "false_positives",
                 "fp_count": len(fp), "fp_per_min": fp_per_min})

    # overhead and CPU per phase
    for phase in PHASES:
        if phase not in marks:
            continue
        s, e = marks[phase]
        if phase == "scan":
            e = e + margin          # the scan itself lasts about a second: also cover the controller's reaction to it
        dur = max(e - s, 1e-6)
        row = {"run_dir": os.path.basename(run_dir), "poll": poll, "run": meta["run"], "phase": "load_" + phase,
               "ctl_kbit_s": None, "ctl_stats_kbit_s": None, "cpu_percent": None}
        if cap is not None:
            row["ctl_kbit_s"] = cap.frame_bytes(s, e) * 8 / 1000.0 / dur
        if stats_msgs:
            i, j = bisect.bisect_left(stats_t, s), bisect.bisect_right(stats_t, e)
            row["ctl_stats_kbit_s"] = (stats_prefix[j] - stats_prefix[i]) * 8 / 1000.0 / dur
        elif phase == "normal" and os.path.exists(pcap):
            sb = openflow_stats_bytes(pcap, s, e)
            if sb is not None:
                row["ctl_stats_kbit_s"] = sb * 8 / 1000.0 / dur
        vals = [v for t, v in cpu if s <= t <= e]
        if vals:
            row["cpu_percent"] = sum(vals) / len(vals)
        rows.append(row)
    return rows


def fmt(values, digits=2, unit=""):
    vals = [v for v in values if v is not None]
    if not vals:
        return "n/a"
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    med = statistics.median(vals)
    return f"{m:.{digits}f} ± {sd:.{digits}f} (median {med:.{digits}f}){unit}"


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "results"
    run_dirs = sorted(glob.glob(os.path.join(root, "poll*_run*")))
    if not run_dirs:
        sys.exit(f"No run folders found in {root}/ (expected poll<P>_run<R>)")

    all_rows = []
    for d in run_dirs:
        r = analyse_run(d)
        if r:
            all_rows.extend(r)
    if not all_rows:
        sys.exit("No usable runs (meta.json missing?)")

    # long CSV
    cols = ["run_dir", "poll", "run", "phase", "detected", "reason", "detection_delay_s", "mitigation_ms",
            "fp_count", "fp_per_min", "ctl_kbit_s", "ctl_stats_kbit_s", "cpu_percent"]
    with open(os.path.join(root, "summary_runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(all_rows)

    polls = sorted({r["poll"] for r in all_rows})

    def pick(poll, phase, key):
        return [r.get(key) for r in all_rows if r["poll"] == poll and r["phase"] == phase]

    def n_runs(poll):
        return len({r["run"] for r in all_rows if r["poll"] == poll})

    lines = ["# Experiment summary", "",
             "Mean ± standard deviation (and median) over the runs of each condition (condition = telemetry polling interval).",
             "With 3 runs per condition the median is shown too, because a single outlier run moves the mean a lot.", ""]

    lines += ["## Detection delay (seconds, attack launched to controller decision)", "",
              "| Polling interval | Runs | " + " | ".join(ATTACK_LABEL[a] for a in ATTACKS) + " |",
              "|---|---|" + "---|" * len(ATTACKS)]
    for p in polls:
        cells = []
        for a in ATTACKS:
            det = pick(p, a, "detected")
            missed = sum(1 for x in det if x == 0)
            cell = fmt(pick(p, a, "detection_delay_s"))
            if missed:
                cell += f" ({missed} missed)"
            cells.append(cell)
        lines.append(f"| {p:g} s | {n_runs(p)} | " + " | ".join(cells) + " |")

    lines += ["", "## Mitigation time (milliseconds, decision to drop rule confirmed by the switch)", "",
              "| Polling interval | " + " | ".join(ATTACK_LABEL[a] for a in ATTACKS) + " |",
              "|---|" + "---|" * len(ATTACKS)]
    for p in polls:
        lines.append(f"| {p:g} s | " + " | ".join(fmt(pick(p, a, "mitigation_ms")) for a in ATTACKS) + " |")

    lines += ["", "## False positives", "",
              "| Polling interval | Instances per run | Instances per minute |", "|---|---|---|"]
    for p in polls:
        lines.append(f"| {p:g} s | {fmt(pick(p, 'false_positives', 'fp_count'))} | {fmt(pick(p, 'false_positives', 'fp_per_min'), 3)} |")

    lines += ["", "## Control-channel overhead (kbit/s on the OpenFlow channel)", "",
              "| Polling interval | Normal traffic, all messages | Normal traffic, statistics only | "
              + " | ".join(f"{ATTACK_LABEL[a]}, all messages" for a in ATTACKS) + " |",
              "|---|---|---|" + "---|" * len(ATTACKS)]
    for p in polls:
        lines.append(f"| {p:g} s | {fmt(pick(p, 'load_normal', 'ctl_kbit_s'))} | {fmt(pick(p, 'load_normal', 'ctl_stats_kbit_s'))} | "
                     + " | ".join(fmt(pick(p, 'load_' + a, 'ctl_kbit_s')) for a in ATTACKS) + " |")

    lines += ["", "## Controller CPU (percent of one core, mean over the phase)", "",
              "| Polling interval | " + " | ".join(ATTACK_LABEL[a] for a in PHASES) + " |",
              "|---|" + "---|" * len(PHASES)]
    for p in polls:
        lines.append(f"| {p:g} s | " + " | ".join(fmt(pick(p, 'load_' + a, 'cpu_percent')) for a in PHASES) + " |")

    open(os.path.join(root, "summary.md"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\nWrote {os.path.join(root, 'summary.md')} and {os.path.join(root, 'summary_runs.csv')}")


if __name__ == "__main__":
    main()