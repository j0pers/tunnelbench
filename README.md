# tunnelbench

Load and soak testing for HTTP CONNECT and SOCKS5 proxies: thousands of long-lived tunnels, every
stall, truncation and reset counted.

[![CI](https://github.com/j0pers/tunnelbench/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/j0pers/tunnelbench/actions/workflows/ci.yml?query=branch%3Amain)
[![Go Reference](https://pkg.go.dev/badge/github.com/j0pers/tunnelbench.svg)](https://pkg.go.dev/github.com/j0pers/tunnelbench)
[![License: MIT](https://img.shields.io/github/license/j0pers/tunnelbench)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/j0pers/tunnelbench)](go.mod)

![A 13-second tunnelbench run through a local HTTP CONNECT proxy](docs/demo.gif)

<sub>A short run through a local proxy on 127.0.0.1 ([how it was recorded](docs/demo.tape)).</sub>

## Why

k6, wrk and similar tools count requests per second. Proxies rarely fail that way: they fail
after minutes, as tunnels that stall, bodies that end early, or a proxy that slowly runs out of
memory or file descriptors. tunnelbench keeps thousands of real tunnels open through one proxy
access, paces downloads through them, and reports every stall, truncation, reset and reconnect.

**Use it responsibly.** Test only proxies you operate or have written permission to test.
tunnelbench generates real traffic: thousands of tunnels and gigabytes of downloads that can slow
the proxy for its other users and count against metered links. See
[Responsible use](#responsible-use).

## Install

```bash
go install github.com/j0pers/tunnelbench@latest     # into $(go env GOBIN), or $(go env GOPATH)/bin; put it on PATH
```

Or download a static binary for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 or
windows/amd64 and `SHA256SUMS` from the
[releases page](https://github.com/j0pers/tunnelbench/releases). `SHA256SUMS` lists every binary,
so check only the one you downloaded, then make it executable under a short name:

```bash
p=linux-amd64                                        # or linux-arm64, darwin-amd64, darwin-arm64
grep -- "-$p\$" SHA256SUMS | sha256sum -c -          # macOS: shasum -a 256 -c - instead of sha256sum -c -
chmod +x tunnelbench-*-$p
xattr -d com.apple.quarantine tunnelbench-*-$p      # macOS, browser downloads only (see below)
sudo mv tunnelbench-*-$p /usr/local/bin/tunnelbench  # or, without sudo, any directory on your PATH
```

On macOS a browser marks downloads as quarantined, and Gatekeeper refuses to run them because the
binaries are not signed; the `xattr` line clears that flag (skip it for `curl` or `gh` downloads,
which are not quarantined).

On Windows, compare `Get-FileHash tunnelbench-*-windows-amd64.exe` with its line in `SHA256SUMS`.
Windows runs the load test only: `inspect` and the generator self-check need Linux (see
[Limits](#limits)).

Or run the container image (linux/amd64 and linux/arm64; the static binary on a distroless base).
Reports go to `./results` in the mounted directory, printed as `/work/results/...`:

```bash
docker run --rm -it -v "$PWD:/work" -w /work --user "$(id -u):$(id -g)" ghcr.io/j0pers/tunnelbench:latest --clients 5 --duration 2m
```

Building from source needs Go 1.26 or newer; there are no dependencies outside the standard library.

## Quick start

**Try it without a proxy** (Go needed): a demo HTTP CONNECT proxy and file server on 127.0.0.1.

```bash
# terminal 1 (Ctrl+C stops it): proxy on 127.0.0.1:18080, user demo, password demo
go run github.com/j0pers/tunnelbench/internal/demo@latest

# terminal 2: Enter for the mode, then 127.0.0.1, 18080, demo, demo, http://127.0.0.1:18081/100MiB.bin
tunnelbench --workload slow --protocol http --clients 3 --connections-per-client 2 \
  --mbps-per-client 4 --max-error-rate 0.005 --startup 3s --duration 20s --results-dir results
```

**Against your proxy**, you need one you are allowed to test, its credentials, and an HTTP(S) file
server reachable from the proxy's exit that serves a large file (e.g. 100 MiB) without compression
or redirects.

```bash
tunnelbench --version
tunnelbench --direct --clients 5 --duration 2m     # control run: straight to the file server
tunnelbench --clients 5 --duration 2m              # the same load through the proxy
```

In CI or a script, give everything as flags and the password in `TUNNELBENCH_PROXY_PASSWORD`:
see [Running in CI](docs/usage.md#running-in-ci).

On a terminal each run asks for what the flags did not give: mode, workload and protocol, then the
proxy host, port, username, password (hidden) and the file URL, then the workload options (Enter
accepts the default shown). A `--direct` run asks only for the file URL and the workload options;
[docs/usage.md](docs/usage.md#what-it-asks) lists every question. Each run prints the plan, runs a
preflight, shows progress, writes `tunnelbench-<run_id>-<N>c.txt` and `.json` to `results/` in
the current directory (`--results-dir DIR` to choose another folder) and ends with their full paths.

**See a result:** [a redacted report from a local run](examples/report.public.md) (proxy, file server
and tunnelbench on loopback addresses in one container; how it was made is in [examples/](examples/)).

## Features

- **Workloads:** `slow` (paced downloads per virtual customer), `hold` (mostly idle tunnels with
  keep-alive probes; detects idle timeouts), `throughput` (unpaced, finds the maximum Mbit/s) and
  `rate` (open loop: new tunnels per second, latency from the scheduled start).
- **Protocols:** HTTP CONNECT with Basic auth, SOCKS5 with username/password; TLS to the target for https.
- **`--direct` control run** straight to the file server, to prove the test bench is clean.
- **`--steps` and knee detection:** grow the load within one run and get the capacity.
- **`--repeat` and medians:** repeat a run and see how stable the result is.
- **Generator self-check:** kernel TCP drops and memory pressure, CPU busy and steal; a suspect
  generator makes the run `INVALID` instead of blaming the proxy.
- **`inspect static | dynamic | diff`:** read-only snapshots of the proxy servers with
  plain-language explanations, and what grew during the test.
- **`report`:** one Markdown report combining a run with the server snapshots, with rule-based
  hints about possible bottlenecks.
- **`redact`:** shareable copies with host names, IPs, URLs and labels replaced.

## Documentation

- [Usage: flags, prompts, files](docs/usage.md)
- [Workloads, steps, repeat and control runs](docs/workloads.md)
- [inspect, report and redact](docs/inspect-and-report.md)
- [Reading results: criteria, error rate, generator self-check](docs/reading-results.md)
- [Example report (redacted)](examples/)

## Recommended workflow

1. **Inspect the servers** (worker/gateway and exit), once before the series:
   `tunnelbench inspect static --role worker --process <proxy-binary>`.
2. **Control run** with `--direct` and the parameters you plan to use. If it is not clean, fix
   the generator host, file server or network first.
3. **Find the knee** with a stepped run whose first step is well below the expected capacity:
   `tunnelbench --steps 10,20,40,60,80 --step-duration 3m`.
4. **Confirm** with a normal run at 70–80 % of that capacity, taking
   `tunnelbench inspect dynamic --role worker --process <proxy-binary>` on each server right before
   and right after it (`--repeat 3` shows how stable it is).
5. **Report:** `tunnelbench report --run results/tunnelbench-<run_id>-<N>c.json --inspect <snapshot>.json ...`.
6. **Redact before sharing:** `tunnelbench redact --keep-labels note <run>.json <snapshots>.json report-<run_id>.md`.

## Statuses and exit codes

| Status | Meaning | Exit code |
|---|---|---|
| `PASS` | Steady state completed and every pass criterion held | 0 |
| `FAIL` | A criterion failed (or, stepped, a knee was found) | 1 |
| `INVALID` | The generator self-check was suspect: the result describes the test bench, not the proxy | 3 |
| `INCOMPLETE` | Interrupted, or steady state never reached; never passes | 130 |
| — | Bad input, environment check or preflight failed; no workload ran | 2 |

## Preparing the generator host

- **Open files:** at least `tunnels + 129` file descriptors. The tool stops with the exact `ulimit`
  command if the hard limit is too low; it never changes system limits.
- **TCP memory (Linux):** slow tunnels keep their receive buffers full. All tunnels share
  `net.ipv4.tcp_mem`; above its middle (pressure) value the kernel drops data and the proxy has to
  retransmit, which looks like a proxy problem. The tool warns before the run and the self-check
  flags it afterwards. Give the host enough RAM or raise `tcp_mem`, or split clients across hosts.
- **Local ports:** `net.ipv4.ip_local_port_range` limits concurrent outbound connections to one
  destination; the `rate` workload also leaves sockets in `TIME_WAIT`.
- **Metered links:** a proxy's exit counts every byte twice (in and out). The default slow run moves
  gigabytes (50 customers × 3 Mbit/s for 20 minutes ≈ 22.5 GB); the `throughput` workload stops at
  `--max-bytes` (default 10 GB).

## Responsible use

Only test proxies you own or have written permission to test, and only through file servers you
control. tunnelbench generates real load: it can degrade a service for its other users and run up
traffic on metered links. The password is asked hidden on a terminal or read from
`TUNNELBENCH_PROXY_PASSWORD` or a file, kept in memory only, and never written to the console,
reports or logs; error text is scrubbed of credentials. Labels are written in plain text, so never put credentials there.

## Limits

- **Linux for the full picture:** the generator self-check and `inspect` read Linux `/proc` and
  `/sys`. On macOS and Windows the load test runs but the kernel checks are not available, and
  `inspect` refuses to run.
- **One generator host per run.** For more load, run several hosts and compare their reports.
- **HTTP/1.1 inside the tunnels:** no HTTP/2, UDP or QUIC (SOCKS5 UDP ASSOCIATE is not used), and
  no compression.

## License

[MIT](LICENSE)
