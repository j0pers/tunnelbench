# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- At the end of a run the terminal shows a short summary (status in words, throughput, live
  tunnels, errors, latency, report path) instead of the full report. The full report is
  unchanged in the `.txt` and `.json` files.

### Fixed

- The throughput workload's pass criteria said "NOT APPLICABLE (hold)"; they now name the workload.
- hold and throughput reports no longer print a per-customer Mbit/s target, "% target" or
  "avg X of Y Mbit/s": those workloads have no rate target.
- Latency lines with no samples say "not measured" (or "-") instead of zeros.
- Direct control runs label the TCP latency row "TCP connect to file server", not "gateway".
- `--proxy-host`, `--proxy-port` and `--file-url` given as flags are recorded as `[flag]` in the
  run parameters, no longer always as `[prompt]`.

## [0.2.0] - 2026-12-20

### Changed

- **Breaking:** reports are written to `results/` in the current directory by default, no longer
  next to the binary (after `go install` that was `~/go/bin/results`). Pass `--results-dir DIR`
  to choose another folder. Every run and `inspect` ends with the absolute paths of the files it
  saved.
- **Breaking:** without a terminal, standard input is no longer read: the five piped lines (host,
  port, username, password, file URL) are replaced by the flags and password sources below.

### Added

- Runs without a terminal, for CI: `--proxy-host`, `--proxy-port`, `--proxy-user` and `--file-url`,
  with the password from the `TUNNELBENCH_PROXY_PASSWORD` environment variable or
  `--proxy-password-file` (never a plain flag). A missing value stops the run with the list of
  missing flags. On a terminal, only the values not given are asked.
- Release binaries for darwin/amd64 and windows/amd64. Windows runs the load test only; `inspect`
  and the generator self-check need Linux.
- Container image `ghcr.io/j0pers/tunnelbench` (linux/amd64 and linux/arm64): the static binary on
  a distroless base, published by the release workflow.

### Fixed

- `--version` of a `go install ...@vX.Y.Z` build prints `tunnelbench vX.Y.Z (go1.27.x)` instead of
  `commit unknown, built unknown`; the commit and build date are shown only when known.

## [0.1.0] - 2026-12-19

First public release.

### Added

- Load and soak testing through HTTP CONNECT and SOCKS5 (RFC 1928 + RFC 1929) proxies, with TLS
  to the target for https and HTTP/1.1 inside every tunnel.
- Workloads: `slow` (paced long-lived downloads per virtual customer), `hold` (idle tunnels with
  keep-alive probes; finds idle timeouts), `throughput` (unpaced downloads, `--max-bytes` guard)
  and `rate` (open-loop new tunnels per second, latency counted from the scheduled start).
- Pass criteria per customer (average rate, live tunnels, worst 60 s window, tunnel deficit) and a
  steady-state error-rate criterion.
- Latency canary: one fresh tunnel and a small Range GET every 5 s during steady state.
- `--direct` control run straight to the file server, and `--baseline` to judge a proxy run's
  error rate against a direct run's.
- `--exit-ip-url` and `--expect-exit-ip`: check once in preflight that the test leaves through the
  exit you meant. Off by default; without them only the file server is contacted.
- `--steps` stepped load with knee detection and `--stop-at-knee`; throughput saturation; rate knees.
- `--repeat` series with a median/min/max/spread summary and an unstable note.
- Generator self-check (kernel TCP drops and memory pressure, CPU busy and steal, rate scheduler
  lag): a suspect generator makes the run `INVALID` instead of blaming the proxy.
- Run metadata: run and group IDs, tool version, generator host, labels, and every parameter with
  where its value came from.
- `inspect static | dynamic | diff`: read-only snapshots of the proxy servers, with plain-language
  hints and a severity-ordered "what grew".
- `report`: one Markdown report combining a run with the server snapshots, with rule-based hints
  about possible bottlenecks.
- `redact`: copies that are safe to share, with host names, IPs, URLs, labels, paths and container
  IDs replaced, and a leak check that deletes any copy still holding an original value.
- `--version`, also correct for `go install` builds; static release binaries for linux/amd64,
  linux/arm64 and darwin/arm64 with `SHA256SUMS`.

### Fixed

Found while preparing the release; listed because pre-release builds were shared.

- `redact` no longer leaves values in public copies: URL queries (also in `--exit-ip-url`, which is
  now recorded without its query), URLs with an IPv6 host or zone ID, URLs that cannot be parsed,
  IPv4-mapped and other spellings of the same address, relative and Windows paths, values that
  JSON escapes, and host names inside inspect file names (also in the public copies' own names).
  Any of these now either gets replaced or makes the leak check fail.
- Latency percentiles of long runs come from a uniform sample of the whole window, say so wherever
  they are shown, and merging phases keeps every phase in proportion.
- Progress output and stop-at-knee checks no longer hold the run's lock while sorting latencies,
  which slowed the load itself on large runs.
- `max_error_rate` in reports is always the flag value; with `--baseline`, the applied limit is
  reported separately as `effective_max_error_rate`.
- A canary probe cut off by its own deadline is counted as `probe_timeout`.
- Rate workload: starts still due when the run ends, because the generator fell behind, are counted
  as scheduled and as scheduling lag (`missed_at_stop`), so the self-check flags them instead of
  the run reporting fewer starts.
- `inspect` matches `--process` names longer than 15 characters, says when no process matched,
  reads cgroup v1 and hybrid limits (unknown is never shown as unlimited), and reads the worker's
  own network namespace for ports, buffers and backlogs.
- `report` pairs snapshots with the run correctly, checks the port range in the worker's own
  network namespace, warns when every local port is reserved, and names the hints a late
  after-snapshot weakens.

[0.2.0]: https://github.com/j0pers/tunnelbench/releases/tag/v0.2.0
[0.1.0]: https://github.com/j0pers/tunnelbench/releases/tag/v0.1.0
