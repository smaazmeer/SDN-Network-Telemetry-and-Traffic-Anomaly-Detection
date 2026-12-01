# Experiment summary

Mean ± standard deviation (and median) over the runs of each condition (condition = telemetry polling interval).
With 3 runs per condition the median is shown too, because a single outlier run moves the mean a lot.

## Detection delay (seconds, attack launched to controller decision)

| Polling interval | Runs | SYN flood | UDP flood | Port scan |
|---|---|---|---|---|
| 1 s | 3 | 2.45 ± 0.19 (median 2.48) | 3.13 ± 0.42 (median 2.89) | 0.66 ± 0.43 (median 0.52) |
| 2 s | 3 | 5.59 ± 0.17 (median 5.55) | 3.99 ± 1.82 (median 3.40) | 1.16 ± 0.84 (median 1.40) |
| 5 s | 3 | 22.63 ± 14.28 (median 14.46) | 14.37 ± 0.29 (median 14.42) | 4.30 ± 0.29 (median 4.30) |

## Mitigation time (milliseconds, decision to drop rule confirmed by the switch)

| Polling interval | SYN flood | UDP flood | Port scan |
|---|---|---|---|
| 1 s | 47.88 ± 39.28 (median 54.80) | 92.64 ± 33.18 (median 106.83) | 19.71 ± 2.88 (median 19.71) |
| 2 s | 82.30 ± 26.55 (median 90.68) | 21.77 ± 23.26 (median 10.54) | 28.28 ± 11.25 (median 33.96) |
| 5 s | 848.01 ± 1384.29 (median 93.69) | 23.21 ± 29.73 (median 9.37) | 15.74 ± 2.61 (median 16.38) |

## False positives

| Polling interval | Instances per run | Instances per minute |
|---|---|---|
| 1 s | 0.00 ± 0.00 (median 0.00) | 0.000 ± 0.000 (median 0.000) |
| 2 s | 0.00 ± 0.00 (median 0.00) | 0.000 ± 0.000 (median 0.000) |
| 5 s | 0.00 ± 0.00 (median 0.00) | 0.000 ± 0.000 (median 0.000) |

## Control-channel overhead (kbit/s on the OpenFlow channel)

| Polling interval | Normal traffic, all messages | Normal traffic, statistics only | SYN flood, all messages | UDP flood, all messages | Port scan, all messages |
|---|---|---|---|---|---|
| 1 s | 49.71 ± 0.32 (median 49.83) | 39.55 ± 0.00 (median 39.55) | 2529.17 ± 3180.70 (median 1166.49) | 1328.08 ± 487.96 (median 1172.07) | 444.13 ± 12.91 (median 439.80) |
| 2 s | 26.37 ± 0.36 (median 26.23) | 19.78 ± 0.00 (median 19.78) | 4221.85 ± 1754.57 (median 4664.48) | 1319.73 ± 526.80 (median 1449.09) | 211.82 ± 66.38 (median 249.19) |
| 5 s | 12.18 ± 0.05 (median 12.21) | 7.91 ± 0.00 (median 7.91) | 3207.12 ± 2665.34 (median 3683.19) | 2300.81 ± 1943.29 (median 3144.74) | 119.74 ± 0.44 (median 119.79) |

## Controller CPU (percent of one core, mean over the phase)

| Polling interval | Normal traffic | SYN flood | UDP flood | Port scan |
|---|---|---|---|---|
| 1 s | 0.53 ± 0.00 (median 0.53) | 23.93 ± 30.73 (median 10.71) | 12.11 ± 4.56 (median 10.29) | 2.67 ± 0.10 (median 2.69) |
| 2 s | 0.29 ± 0.05 (median 0.30) | 41.40 ± 17.46 (median 50.55) | 11.86 ± 4.13 (median 14.05) | 1.62 ± 0.44 (median 1.81) |
| 5 s | 0.17 ± 0.00 (median 0.17) | 40.78 ± 33.27 (median 58.98) | 22.65 ± 19.12 (median 31.71) | 0.94 ± 0.11 (median 0.88) |
