# inspect, report and redact

## inspect

Read-only snapshots of a server's state. They never change anything, open no network connections
and work as a normal user; anything unreadable is marked `needs root` or `not present`. `static`
and `dynamic` run on Linux only; `diff` works anywhere.

```bash
tunnelbench inspect static  --role worker --process proxyd [--interface eth0] [--label note=...]
tunnelbench inspect dynamic --role worker --process proxyd
tunnelbench inspect diff before.json after.json
```

Every file carries the same header: `schema_version`, `kind`, `role` (`generator`, `worker`,
`exit`, `other`), hostname, UTC timestamp (with fractions of a second; files from older versions
have whole seconds and still load), tool version and labels. Output goes to `--results-dir`
(`results/`) as `inspect-<kind>-<role>-<host>-<UTC>.{json,md}`; the Markdown is also printed.

**static** — settings, once before a test series: host (kernel, virtualization, CPUs, memory),
capacity-relevant sysctls (`tcp_mem`, `tcp_rmem`/`tcp_wmem`, `ip_local_port_range`, `somaxconn`,
conntrack, ...), interfaces (speed, MTU, queues), processes given with `--process` (open-files
limits, cgroup `memory.max`/`cpu.max`, own network namespace and its TCP buffers, and application
limits from an environment **allowlist**: `PROXY_MAX_*`, `GOMAXPROCS`, `GOMEMLIMIT`, `GOGC` — no
other environment variable is ever read out) and IPVS. A "Limits at a glance" section explains them
with numbers, e.g. how much memory TCP may use, the worst-case buffer memory of 1,000 tunnels, or
the number of local ports.

Some of these limits belong to a network namespace (`tcp_rmem`/`tcp_wmem`, `ip_local_port_range`
and its reserved ports, `somaxconn`, `tcp_max_syn_backlog`, `tcp_slow_start_after_idle`). For a
process in its own namespace (a Docker container) the lines use that namespace's values, as
"network namespace of proxyd (pid 1234): ..."; the host's line follows, marked "host:", only when it
differs. The report works these lines out again from the readings, so older snapshots get them too.

`--process` matches the process name in `/proc/PID/comm`, which the kernel cuts to 15 characters.
A longer name matches on its first 15 characters and must also be the file name of the program
(`argv[0]`), so another program with the same first 15 characters is not taken for it. A name that
matches no process is said in the snapshot ("no process named X found") and in the report.

Container limits come from cgroup v2 (`memory.max`, `cpu.max`) or, on cgroup v1 and hybrid hosts,
from the v1 controllers (`memory.limit_in_bytes`, `cpu.cfs_quota_us`/`cpu.cfs_period_us`); both are
shown in the v2 form. Each controller is read from the hierarchy `/proc/PID/cgroup` puts it in,
and `cgroup_version` says where the memory controller is (`v1`, `v2`, or `hybrid`: v1 memory on a
host that also has v2). A cgroup that cannot be found
is `unknown`, never "unlimited". On v1, dynamic snapshots do not read cgroup memory use and OOM
events yet and say so.

**dynamic** — state and counters, right before and right after each test: CPU busy and steal,
memory, load; host TCP counters (receive-queue drops, memory pressure, listen overflows,
retransmits, softnet drops, sockstat); conntrack and IPVS entries; interface counters; per process
RSS, threads, open fds, cgroup memory and OOM events, and the TCP counters of its own network
namespace.

**diff** — two dynamic snapshots of the same host and role: counter deltas (a counter that went
down is shown as `reset`), gauges before → after, processes matched by name and PID (a changed PID
is `restarted`), and on top a severity-ordered "what grew" (`critical`, `warning`, `info`), e.g.
`warning: TCPRcvQDrop +88628 in netns of proxyd (pid 1234) — packets dropped for lack of TCP memory`.

## report

```bash
tunnelbench report --run results/tunnelbench-<run_id>-<N>c.json --inspect <file>.json ... [--out report.md]
```

Combines a run report (or a `--repeat` summary, whose per-run reports are found next to it) with
any number of inspect files in any order. Snapshots are grouped by role and host: the latest static,
the last dynamic before the run and the first after it, diffed automatically (a given diff file is
used as is). Missing or misordered snapshots are reported as warnings, never as errors; so is an
after-snapshot taken more than 5 minutes after the run ended, whose diff may include the next test.
That warning names the hints it weakens: link saturation is an average over the whole snapshot
interval, so idle time after the run lowers it and a later, heavier test raises it, and the connection-tracking and open-files hints use the
value at the after-snapshot, not the peak during the run.
The report names files and directories by their last element only, never by a local path.

Sections: Summary (status — with critical server events next to it — workload, result line,
reasons, time span), Possible bottlenecks, Test setup, Generator health, one section per server
(limits at a glance, what grew, key gauges), Results detail, Data sources. The bottleneck rules link
symptoms on the generator with evidence on the servers, always stated as "possible", for example:

- body stalls on the generator and TCP receive-queue drops on a server → TCP memory pressure on that server;
- connect timeouts or 504s and a server interface above 80 % of its speed → link near saturation;
- a restarted process or an OOM kill; accept-queue overflows; conntrack or open files ≥ 90 % of their limit;
- peak tunnels ≥ 90 % of `ip_local_port_range` (the host's, and that of a process with its own
  network namespace, minus its reserved ports) or `PROXY_MAX_GLOBAL_CONNS`;
- a generator-INVALID run always comes first: the results describe the test bench, not the proxy.

The report reads JSON only and works on any OS.

## redact

```bash
tunnelbench redact [--keep-labels note] [--write-map] run.json snapshots*.json report.md
```

Writes `<name>.public.<ext>` next to each input and never changes the originals. Inspect file names
contain the host name (`inspect-static-worker-<host>-<UTC>.json`); it is replaced inside such names
wherever they appear, and in the public copy's own name (`inspect-static-worker-host-1-<UTC>.public.json`). Host names become
`host-N`, proxy hosts `proxy-N.example`, URL hosts `files-N.example` (path kept, query removed; a URL that cannot
be parsed becomes `http://URL-REDACTED`),
IPs documentation addresses (`192.0.2.x`, `2001:db8::x`; every textual form of one address gets
the same placeholder: upper case, uncompressed, and IPv4-mapped forms, dotted `::ffff:a.b.c.d` or hex
`::ffff:cb00:7107`, which keep their `::ffff:` prefix and get a `192.0.2.x` address), label values `<redacted>` (except
`--keep-labels`), image digests `sha256:<redacted>`, container IDs `ctr-N` and the path fields
`results-dir`, `ca-file`, `baseline` and `root`, absolute or relative, Unix or Windows, their last
element (`../runs/prod/direct.json` becomes `direct.json`, `C:\runs\ca.pem` becomes `ca.pem`), also where the same path appears in text. Other
paths in free text are not recognized as paths and stay as they are. Numbers, statuses, metrics, tool version, OS/kernel/CPU, sysctl values, run IDs and roles
are kept. The same value gets the same placeholder in every file given together, so give the JSON
files together with the Markdown made from them.

After writing, every output is scanned for every original value (in a JSON copy also in its
JSON-escaped form, and for addresses in every textual form); if one remains, the file is
named (never the value), removed, and the command exits 1. If the removal fails, redact says the
leaking file is still on disk, with its path. `--write-map` also writes
`redact-map.json`, which maps placeholders back to originals: **never publish it**.
