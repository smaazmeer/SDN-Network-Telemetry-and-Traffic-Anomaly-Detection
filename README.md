# Project 27 – SDN Network Telemetry and Traffic Anomaly Detection with Flow Statistics

A Mininet + Open vSwitch + OS-Ken pipeline that polls OpenFlow 1.3 flow/port statistics, exports them to Prometheus/Grafana, detects SYN/UDP floods and TCP port scans statistically (EWMA/z-score and port entropy), and blocks attackers with OpenFlow drop rules. It also measures the effect of the polling interval (1, 2, 5 s).

Full write-up: `REPORT.md`. Network design: `ARCHITECTURE.md`. Known weaknesses: `Project 27 Limitations and Out-of-Scope Notes.md`.

## Files

| File | Purpose |
|---|---|
| `telemetry_controller(FINAL).py` | OS-Ken controller: forwarding, polling, detectors, mitigation, Prometheus exporter, event log |
| `proposal_topo.py` | Final topology (3 switches, 4 hosts); also usable standalone with `sudo python3 proposal_topo.py` |
| `run_experiment.py` | Runs one experiment (one polling interval, one run number) end to end |
| `analyze.py` | Builds `summary_runs.csv` and `summary.md` from the run folders |
| `grafana_dashboard.json` | Grafana dashboard (11 panels, Prometheus data source) |
| `prometheus.yml` | Prometheus config (scrapes `localhost:9101` every 1 s) |
| `custom_topo.py` | Development-only two-router topology (not used for results) |
| `results/` | `poll<P>_run<R>/` folders, `summary_runs.csv`, `summary.md` |

## Requirements
- Linux VM (developed on Kali), root access (`sudo`)
- Python 3, Mininet, Open vSwitch
- `os-ken` and `prometheus_client` in a virtualenv (the scripts expect `ryu-venv/bin/osken-manager`):
  ```bash
  python3 -m venv ryu-venv
  ryu-venv/bin/pip install os-ken prometheus_client
  ```
- `tshark`, `hping3`, `nmap`, `ping`:
  ```bash
  sudo apt install tshark hping3 nmap mininet openvswitch-switch
  ```
- Optional, for the dashboards: Prometheus and Grafana OSS

## Run one experiment
Make sure no controller is already running (ports 6653 and 9101 free), then:
```bash
sudo python3 run_experiment.py --poll 1 --run 1 \
     --controller "telemetry_controller(FINAL).py" \
     --osken ryu-venv/bin/osken-manager --out results
```
Options: `--block` (drop-rule timeout, default 10 s), `--normal` (30 s), `--attack` (20 s), `--tail` (15 s), `--metrics-port` (9101).

Each run creates `results/poll<P>_run<R>/` containing `events.csv`, `marks.csv`, `cpu.csv`, `controlplane.pcapng`, `controller.log`, `meta.json`, `ping_*.txt`. The full set used in the report was:
```bash
for p in 1 2 5; do for r in 1 2 3; do
  sudo python3 run_experiment.py --poll $p --run $r \
       --controller "telemetry_controller(FINAL).py" --osken ryu-venv/bin/osken-manager
done; done
```
A run takes about 3–4 minutes.

## Analyse
```bash
python3 analyze.py results
```
This writes `results/summary_runs.csv` and `results/summary.md` (detection delay, mitigation time, false positives, control-channel overhead, controller CPU). Computing the "statistics only" overhead for normal traffic needs `tshark`.

## Dashboards (optional)
1. Start Prometheus with `prometheus --config.file=prometheus.yml` (scrapes the controller on `localhost:9101`).
2. In Grafana, add a Prometheus data source (`http://localhost:9090`), then import `grafana_dashboard.json`.
3. For manual testing, start the controller yourself, for example:
   ```bash
   POLL_INTERVAL=1 ryu-venv/bin/osken-manager "telemetry_controller(FINAL).py"
   sudo python3 proposal_topo.py
   ```
   Then on `mininet>`: `h4 hping3 -S --flood -p 80 10.0.0.3`, or `h4 nmap -n -sS -p 1-100 10.0.0.3`.

Note: `run_experiment.py` does not start Prometheus/Grafana. Keep the monitoring stack either always on or always off across all runs, and state which in the report (limitation 30).

## Controller settings (environment variables)
`POLL_INTERVAL` (5), `Z_SCORE` (3), `MAX_PPS` (500), `STRIKE_COUNTS` (3), `ALPHA` (0.1), `BLOCK_TIMEOUT` (10), `PRIORITY` (100), `ENTROPY_THRESHOLD` (3.0), `MIN_SCAN_PACKETS` (10), `MIN_NEW_FLOW_RATE` (20), `METRICS_PORT` (9101), `EVENT_LOG` (path of the event CSV; unset to disable).

## Troubleshooting
- "A controller is already running": stop any `osken-manager` process and run `sudo mn -c`.
- Empty capture: check `tshark.log` in the run folder.
- `osken-manager not found`: pass `--osken` with the path to your virtualenv's command.

## Team
Muhammad Aazmeer (24K-0978), Hassan Ahmed (24K-1008), Abdullah (24K-0822) – FAST-NUCES Karachi.
