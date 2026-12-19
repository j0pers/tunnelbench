# Reading results

## Progress

Every `--progress-interval` (5s) a line shows established vs planned tunnels, current Mbit/s, the
per-customer min/p50/max, how many customers are below 90 %, errors and reconnects, payload so
far, generator CPU and, in steady state, the canary. `gen drops N` appears when the generator's own
kernel dropped received data. Stepped and repeated runs prefix `step N/M` or `repeat i/N`.

## Statuses

| Status | Meaning | Exit code |
|---|---|---|
| `PASS` | Steady state completed and every pass criterion held | 0 |
| `FAIL` | A criterion failed, tunnels never came up, aggregate below 90 %, no payload, or (stepped) a knee was found | 1 |
| `INVALID` | The generator self-check was suspect; `generator_health.status_without_generator_check` keeps the proxy-only result | 3 |
| `INCOMPLETE` | Interrupted, or steady state never reached. Never passes; takes priority over INVALID | 130 |
| — | Bad input, environment check or preflight failed; no workload ran | 2 |

## Pass criteria (slow)

Per customer, over steady state only:

| Criterion | Requirement (defaults) | Measured from |
|---|---|---|
| `avg_payload_rate` | average ≥ 90 % of its rate | byte counters at steady start and end |
| `avg_live_tunnels` | average ≥ 90 % of its tunnels | exact per-tunnel up/down timestamps |
| `worst_window_payload_rate` | every full 60 s window ≥ 90 % of its rate | byte counters sampled every 1 s |
| `tunnel_deficit_duration` | never below 90 % of its tunnels for 30 s in a row | exact per-tunnel up/down timestamps |

If steady state is shorter than 60 s (or 30 s), the window (or deficit) criterion is marked **not
evaluated**. Brief isolated failures do not fail a run by themselves; every violation is listed with
the customer, value, threshold and position in steady state.

## Error rate

Aggregate over all customers, steady state only: errors / units ≤ `--max-error-rate` (0.005).

- errors = failed tunnel opens + abnormal drops (drops minus clean server closes);
- units = open attempts + HTTP responses + tunnels already up when steady state began, so a tunnel
  opened in startup that fails in steady state always counts;
- each event counts in the phase current when its result is recorded; results after the end are
  not counted. The hold workload adds probes to the units; rate uses failed (incl. backlog) over
  scheduled.

The file server and the bench network have errors of their own, so a FAIL may come from them
rather than the proxy. When a run fails **only** on its error rate (every other check passed),
the report says so, lists the steady error categories with counts, and suggests a control run.
The default limit stays 0.5 %; to account for a noisy bench:

1. Run `tunnelbench --direct` with the same workload and the same file URL. It measures the
   bench's own error rate, with no proxy.
2. Rerun the proxy test with `--baseline <that run's report.json>`. The limit becomes
   `--max-error-rate` + the direct error rate, and the report shows both rates:
   `error rate 2.000% vs direct baseline 2.500% (25 errors / 1000 units, ...); limit 3.000%
   (--max-error-rate 0.500% + direct baseline 2.500%)`. The JSON has `criteria.error_rate_baseline`.

In the JSON, `max_error_rate` is always the `--max-error-rate` flag. The limit actually applied is
`effective_max_error_rate` (in `criteria`, in `knee.thresholds` and in each step's `error_rate`);
`knee.thresholds` and each step also give `baseline_error_rate` when `--baseline` was used. Reports
written before these fields existed have no `effective_max_error_rate`; there, add
`max_error_rate` and the baseline's `error_rate` (in `criteria.error_rate_baseline`). A stepped
report from before this change has the applied limit in `knee.thresholds.max_error_rate`.

`--baseline` refuses a report that is not a `--direct` run, used another file URL (compared after
normalising case, default port and an empty path), another workload (each workload counts errors
over different units), is a stepped run, or is `INCOMPLETE`/`INVALID`. A different number of
virtual customers is allowed but noted. A short control run has a noisy rate (1 error in 50 is
2 %), so check its error and unit counts before relying on it. The other way is to raise
`--max-error-rate` above the direct error rate yourself.

The file URL check cannot see the query string: reports store it as `QUERY-REDACTED`, so two URLs
that differ only in their query (`/get?file=1G` and `/get?file=10M`) count as the same file. This is
deliberate. A signed URL (an S3 presigned URL, a CDN token) gets a new query every time it is
signed, and comparing queries would refuse a baseline of the same file. A hash of the query would
also not be safe to publish: a query with few possible values can be found by hashing candidates.
If your server picks the file by its query, make sure the baseline and the proxy run fetched the
same file: `preflight.file_size_bytes` in both reports (the size after the URL in the text
report) must match.

## Generator self-check

On Linux the tool reads the kernel's TCP counters at run start, at the start of steady state and at
the end, samples TCP memory every second and reads `tcp_mem`, `tcp_rmem` and `tcp_wmem` once. The
generator is **SUSPECT** when, during steady state:

- TCPRcvQDrop / InSegs exceeds `--gen-max-drop-ratio` (0.0001);
- TCPMemoryPressures exceeds `--gen-max-pressures` (0);
- peak TCP memory reached the `tcp_mem` pressure value;
- average host CPU busy was above 85 % or steal above 10 %;
- (rate) the scheduling lag p99 exceeded `--gen-max-sched-lag` (50 ms).

The run is then `INVALID`, the text report starts with a `GENERATOR SUSPECT` banner listing every
reason, and the JSON has `generator_health`. Off Linux the kernel counters are marked not available.

## Report sections

- Startup vs steady state: payload, Mbit/s, attempts, errors, tunnels live when measurement began.
- Tunnel stability: live tunnels, missing tunnel-seconds, availability, drops, reconnects,
  recovery time, tunnels down at the end and never established.
- Pass criteria and every violation; per-customer throughput, worst window and deficit.
- Latency p50/p95/p99 of tunnel establishment, TCP connect, TLS and first byte, per phase.
  Up to 1,000,000 values per series and window are kept as they are. Past that, the kept values
  are a uniform random sample of the whole window, so a slowdown late in a long run still shows:
  the percentiles are marked `from a uniform sample of N of M` wherever they are shown (latency
  tables, a line under the hold and step tables, and the rate and hold result lines in the text and
  Markdown reports), and the JSON has `"n"` (kept) and `"sampled_from"` (seen). `max` is always exact.
- Latency canary: probes and their latency; `not measured` (`null`) means no samples, never zero.
- Errors by category (`proxy_auth_rejected_407`, `proxy_connect_status_502`, `socks_reply_5`,
  `body_stall_timeout`, `body_truncated`, ...) with up to 3 sanitized samples each.
- Generator: process CPU, host CPU busy and steal, RSS, heap and goroutines.
- Workload sections: steps and knee, hold, throughput, rate, and the repeat summary.

## How to read a result

- A PASS is a **tested operating point** for this access and path at this load: not the maximum
  capacity of the proxy, not a count of independently provisioned customers, and not a latency SLO.
- A FAIL does not by itself show where the bottleneck is. Compare with the server snapshots
  (`inspect` and `report`) and with a `--direct` control run.
- A short loss on one tunnel can be hidden for a few seconds by data the kernel had already
  buffered; sustained problems show up as a rate shortfall, stalls and drops.
