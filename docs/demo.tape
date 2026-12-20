# The README demo: a short run through a local HTTP CONNECT proxy to a local
# file server, both on 127.0.0.1 (internal/demo). No real host is involved.
# Regenerate from the repository root with:  vhs docs/demo.tape
#
# Without a terminal the proxy endpoint and file URL come from flags and the
# password from TUNNELBENCH_PROXY_PASSWORD (set in the hidden setup).

Output docs/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 760
Set Padding 16
Set TypingSpeed 25ms
Set Theme "Catppuccin Mocha"

Hide
Type "export PS1='$ ' TZ=UTC D=/tmp/tunnelbench-demo; mkdir -p $D && go build -o $D/tunnelbench . && go build -o $D/demo-servers ./internal/demo && cd $D && rm -f results/tunnelbench-*.txt && (./demo-servers >/dev/null 2>&1 &) && export TUNNELBENCH_PROXY_PASSWORD=demo PATH=$D:$PATH && sleep 1 && clear"
Enter
Sleep 15s
Show

Type "tunnelbench --proxy-host 127.0.0.1 --proxy-port 18080 --proxy-user demo --file-url http://127.0.0.1:18081/100MiB.bin --clients 3 --connections-per-client 2 --mbps-per-client 4 --startup 3s --duration 10s --progress-interval 2s </dev/null | sed '/tunnelbench report/q'"
Sleep 300ms
Enter
Sleep 15s
Type "grep -E '^STATUS|^  payload .* avg|customers meeting' results/tunnelbench-*.txt"
Sleep 300ms
Enter
Sleep 4s

Hide
Type "pkill -x demo-servers"
Enter
