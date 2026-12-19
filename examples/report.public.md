# tunnelbench report — 20261219T022013Z-0f6476

## Summary

- **status: PASS** — workload slow, mode proxy
- server events: 0 critical, 0 warning
- achieved 19.992 of 20.000 Mbit/s, error rate 0.00%
- run id 20261219T022013Z-0f6476
- time span (UTC): 2026-12-19T02:20:13Z -> 2026-12-19T02:21:33Z (1m20s)

## Possible bottlenecks

- no server-side bottleneck detected in the collected data

## Test setup

- tool: tunnelbench v0.0.0-20261219022009-54aaab8f0682 (commit 54aaab8f0682, clean) go1.27.3
- generator: host-1, linux/arm64, kernel 5.15.49-linuxkit, 5 CPUs, 8.23 GB RAM
- labels: note=local-demo

| parameter              | value                             | source  |
| ---------------------- | --------------------------------- | ------- |
| direct                 | false                             | default |
| protocol               | http                              | default |
| proxy_host             | proxy-1.example                         | prompt  |
| proxy_port             | 18080                             | prompt  |
| file_url               | http://192.0.2.1:18081/100MiB.bin | prompt  |
| clients                | 5                                 | flag    |
| connections-per-client | 2                                 | flag    |
| mbps-per-client        | 4                                 | flag    |
| duration               | 1m15s                             | flag    |
| startup                | 5s                                | flag    |
| progress-interval      | 15s                               | flag    |
| workload               | slow                              | default |
| max-error-rate         | 0.005                             | default |
| gen-max-drop-ratio     | 0.0001                            | default |
| gen-max-pressures      | 0                                 | default |
| repeat                 | 1                                 | default |
| results-dir            | results                           | flag    |
| ca-file                |                                   | default |
| baseline               |                                   | default |
| exit-ip-url            |                                   | default |
| expect-exit-ip         |                                   | default |

## Generator health

- ok
- steady: TCPRcvQDrop 0, memory pressures 0, retransmits 880; peak TCP memory 45285 pages
- host CPU busy 6% (steady average), steal 0%

## Server host-1 (worker)

### Limits at a glance

- one connection may buffer up to 6144 KB received and 4096 KB to send; a proxied tunnel uses 2 sockets (client side and upstream), so one tunnel may buffer up to 20480 KB and 1000 tunnels could need up to 20972 MB in the worst case
- 28232 local ports (32768-60999) = at most 28232 concurrent outbound connections from one source IP to one destination IP:port
- demo-proxy (pid 7) may open 1048576 files = at most about 1048576 sockets (hard limit 1048576)
- demo-proxy (pid 7) container memory limit: 1074 MB (memory.max)
- the connection tracker can track at most 262144 connections at once (beyond that new connections are dropped)
- a listener can queue at most 4096 accepted and 512 half-open connections in a burst (somaxconn, tcp_max_syn_backlog)
- tcp_slow_start_after_idle = 1: long-lived connections that pause (idle tunnels, paced downloads) restart slow start and are slower right after the pause
- eth0: 10000 Mbit/s, MTU 65535, 1 rx / 1 tx queues
- ip6tnl0: speed unknown, MTU 1452, 1 rx / 1 tx queues
- lo: speed unknown, MTU 65536, 1 rx / 1 tx queues
- tunl0: speed unknown, MTU 1480, 1 rx / 1 tx queues

### What grew

2026-12-19T02:20:12.106394508Z -> 2026-12-19T02:21:33.200883296Z (81 s)

- info: EstabResets +30 in host — established connections were reset
- info: RetransSegs +992 in host — segments retransmitted
- info: time_squeeze +30 in host — packet processing ran out of its time budget (CPU too busy)

### Key gauges

| scope              | gauge          | before  | after   |
| ------------------ | -------------- | ------- | ------- |
| host               | sockstat.mem   | 10      | 2       |
| host               | sockstat.tw    | 0       | 25      |
| host               | MemAvailable   | 3.52 GB | 3.53 GB |
| demo-proxy (pid 7) | RSS            | 5.0 MB  | 7.6 MB  |
| demo-proxy (pid 7) | open fds       | 8       | 12      |
| demo-proxy (pid 7) | threads        | 4       | 7       |
| demo-proxy (pid 7) | memory.current | 15.3 MB | 18.8 MB |

## Results detail

```
pass criteria (every customer, steady state only, threshold 90%)
  average payload rate >= 3.600 Mbit/s                                     evaluated
  average live tunnels >= 1.8 of 2                                         evaluated
  worst full 60 s window >= 3.600 Mbit/s (1 s byte samples)                evaluated
  never < 1.8 of 2 tunnels live for 30 s in a row (exact timestamps)       evaluated
  aggregate steady error rate <= 0.500% (failed opens + abnormal drops / opens + responses + carried tunnels) evaluated
    measured 0.000% (0 errors / 10 units, 10 of them carried tunnels), threshold 0.500%: ok
  violations: none
```

## Data sources

| file                                                      | kind    | role      | host         | timestamp                      |
| --------------------------------------------------------- | ------- | --------- | ------------ | ------------------------------ |
| tunnelbench-20261219T022013Z-0f6476-5c.json               | run     | generator | host-1 | 2026-12-19T02:20:13Z           |
| inspect-static-worker-host-1-20261219T022012Z.json  | static  | worker    | host-1 | 2026-12-19T02:20:12.093324425Z |
| inspect-dynamic-worker-host-1-20261219T022012Z.json | dynamic | worker    | host-1 | 2026-12-19T02:20:12.106394508Z |
| inspect-dynamic-worker-host-1-20261219T022133Z.json | dynamic | worker    | host-1 | 2026-12-19T02:21:33.200883296Z |
