# Example

`report.public.md` is a combined report (`tunnelbench report`) after `tunnelbench redact`, from a
**local run**: everything ran on loopback addresses inside one Linux container (2 CPUs), so the
numbers say nothing about a real proxy or network.

- proxy: the small HTTP CONNECT proxy in [`internal/demo`](../internal/demo) on 127.0.0.1, Basic auth
- file server: the same program on 127.0.0.2, serving a 100 MiB file
- load: 5 virtual customers x 2 tunnels at 4 Mbit/s each (20 Mbit/s in total), 5 s startup, 75 s
  steady state, `slow` workload
- server data: `inspect static` and `inspect dynamic` of the `demo-proxy` process before the run,
  `inspect dynamic` after it

`redact` replaced the proxy address with `proxy-1.example`, the file server's with `192.0.2.1` (an
address reserved for documentation) and the container's host name with `host-1`. Labels other than
`note` were not kept. The tool line was shortened by hand: the run used a build made from the
v0.1.0 code just before the tag, whose commit is not in this repository.

To reproduce, from a clone of this repository on Linux (`inspect` reads Linux `/proc`, and other
systems may route only 127.0.0.1 to loopback). On macOS or Windows, run the same commands inside
`docker run --rm -it -v "$PWD":/src -w /src golang:1.27 bash`.

```bash
go build -o tunnelbench . && go build -o demo-proxy ./internal/demo
out=$(mktemp -d)                                     # a fresh folder for this run's files
./demo-proxy -files 127.0.0.2:18081 & demo=$!
./tunnelbench inspect static  --role worker --process demo-proxy --label note=local-demo --results-dir $out
./tunnelbench inspect dynamic --role worker --process demo-proxy --label note=local-demo --results-dir $out
TUNNELBENCH_PROXY_PASSWORD=demo ./tunnelbench --proxy-host 127.0.0.1 --proxy-port 18080 \
  --proxy-user demo --file-url http://127.0.0.2:18081/100MiB.bin </dev/null \
  --clients 5 --connections-per-client 2 --mbps-per-client 4 --startup 5s \
  --duration 75s --results-dir $out --label note=local-demo
./tunnelbench inspect dynamic --role worker --process demo-proxy --label note=local-demo --results-dir $out
./tunnelbench report --run $out/tunnelbench-*-5c.json $(for f in $out/inspect-*.json; do printf -- '--inspect %s ' "$f"; done)
./tunnelbench redact --keep-labels note $out/tunnelbench-*-5c.json $out/inspect-*.json $out/report-*.md
kill $demo
ls $out/*.public.*
```
