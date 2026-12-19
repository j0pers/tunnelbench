package main

import (
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// copyTree copies testdata (keeping symlinks) so the test can make files
// unreadable without touching the repository.
func copyTree(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, to)
		case d.IsDir():
			return os.MkdirAll(to, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestInspectStatic(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "inspect"))
	asRoot := os.Geteuid() == 0
	if !asRoot { // what a normal user cannot read on a real host
		for _, f := range []string{"proc/1234/root/proc/sys/net/ipv4/tcp_wmem", "proc/5678/limits"} {
			if err := os.Chmod(filepath.Join(root, f), 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	labels := &LabelSet{}
	labels.add("exit=nl")
	at := time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC)
	s := collectStatic(staticOptions{Root: root, Role: "worker", Processes: []string{"proxyd"}, Labels: labels, PageSize: 4096, Now: at})

	t.Run("header and host", func(t *testing.T) {
		if s.SchemaVersion != 1 || s.Kind != "static" || s.Role != "worker" || s.Hostname != "worker-1" || s.Timestamp != "2026-11-27T14:30:00Z" ||
			s.Labels["exit"] != "nl" || s.Tool.GoVersion == "" {
			t.Fatalf("header %+v", s.InspectHeader)
		}
		h := s.Host
		if h.Kernel.Value != "6.8.0-48-generic" || h.CPUs != 2 || h.CPUModel != "AMD EPYC 7B13 64-Core Processor" || h.MemTotalBytes != 4096000000 ||
			h.SwapTotalBytes != 0 || !h.CPUHypervisorFlag || h.HypervisorType.Status != readNotPresent || h.ProductName.Value != "KVM" ||
			h.Virtualization != "virtual machine likely: CPU reports a hypervisor, product KVM" {
			t.Fatalf("host %+v", h)
		}
	})

	t.Run("sysctl parsing and missing conntrack", func(t *testing.T) {
		if len(s.Sysctls) != len(staticSysctls) {
			t.Fatalf("%d sysctls", len(s.Sysctls))
		}
		want := map[string]string{"net.ipv4.tcp_mem": "93750\t125000\t375000", "net.ipv4.tcp_congestion_control": "bbr",
			"net.ipv4.ip_local_port_range": "32768\t60999", "net.core.somaxconn": "4096", "fs.nr_open": "1048576"}
		for name, v := range want {
			if r := s.sysctl(name); r.Status != readOK || r.Value != v || r.Meaning == "" {
				t.Errorf("%s = %+v, want %q", name, r, v)
			}
		}
		for _, name := range []string{"net.netfilter.nf_conntrack_max", "net.netfilter.nf_conntrack_tcp_timeout_established"} {
			if r := s.sysctl(name); r.Status != readNotPresent || r.Value != "" {
				t.Errorf("%s = %+v, want not present", name, r)
			}
		}
		if v := s.triple("net.ipv4.tcp_rmem"); len(v) != 3 || v[2] != 6291456 {
			t.Errorf("tcp_rmem %v", v)
		}
	})

	t.Run("interfaces", func(t *testing.T) {
		if len(s.Interfaces) != 2 {
			t.Fatalf("interfaces %+v", s.Interfaces)
		}
		eth, lo := s.Interfaces[0], s.Interfaces[1]
		if eth.Name != "eth0" || eth.SpeedMbps.Value != "10000" || eth.MTU.Value != "1500" || eth.RxQueues != 2 || eth.TxQueues != 2 || eth.TxQueueLen.Value != "1000" {
			t.Errorf("eth0 %+v", eth)
		}
		if lo.Name != "lo" || lo.SpeedMbps.Status != readUnknown || lo.MTU.Value != "65536" || lo.RxQueues != 1 {
			t.Errorf("lo %+v (speed -1 must be unknown)", lo)
		}
		only := collectStatic(staticOptions{Root: root, Role: "worker", Interfaces: []string{"eth0"}, PageSize: 4096, Now: at})
		if len(only.Interfaces) != 1 || only.Interfaces[0].Name != "eth0" {
			t.Errorf("--interface eth0: %+v", only.Interfaces)
		}
	})

	t.Run("processes: own netns, host netns, needs root", func(t *testing.T) {
		if len(s.Processes) != 2 {
			t.Fatalf("processes %+v (sshd must not match)", s.Processes)
		}
		own, host := s.Processes[0], s.Processes[1]
		if own.PID != 1234 || own.NetNS.Value != "own" || own.OpenFilesSoft.Value != "65536" || own.OpenFilesHard.Value != "1048576" ||
			own.Cgroup.Value != "/system.slice/docker-abc123.scope" || own.MemoryMax.Value != "1073741824" || own.CPUMax.Value != "200000 100000" {
			t.Fatalf("pid 1234 %+v", own)
		}
		if len(own.NetNSSysctls) != len(netnsSysctls) {
			t.Fatalf("own netns sysctls %+v", own.NetNSSysctls)
		}
		wantNS := map[string]string{"net.ipv4.tcp_rmem": "4096\t87380\t2097152", "net.ipv4.tcp_notsent_lowat": "131072",
			"net.ipv4.tcp_slow_start_after_idle": "0", "net.ipv4.ip_local_port_range": "1024\t65000",
			"net.ipv4.ip_local_reserved_ports": "80,443,10000-10009", "net.ipv4.tcp_max_syn_backlog": "512", "net.core.somaxconn": "1024"}
		for i, name := range netnsSysctls {
			r := own.NetNSSysctls[i]
			if r.Name != name {
				t.Fatalf("netns sysctl %d is %s, want %s", i, r.Name, name)
			}
			if want, ok := wantNS[name]; ok && (r.Value != want || !r.ok()) {
				t.Errorf("netns %s = %+v, want %q", name, r, want)
			}
		}
		if host.PID != 5678 || host.NetNS.Value != "host" || len(host.NetNSSysctls) != 0 || host.MemoryMax.Status != readNotPresent {
			t.Fatalf("pid 5678 %+v", host)
		}
		if asRoot {
			t.Skip("running as root: the needs-root cases cannot be reproduced")
		}
		if own.NetNSSysctls[1].Status != readNeedsRoot || host.OpenFilesSoft.Status != readNeedsRoot || host.OpenFilesHard.Status != readNeedsRoot {
			t.Errorf("needs root: wmem %+v, limits %+v", own.NetNSSysctls[1], host.OpenFilesSoft)
		}
	})

	t.Run("IPVS", func(t *testing.T) {
		if !s.IPVS.Present || s.IPVS.VirtualServices != 2 {
			t.Errorf("ipvs %+v", s.IPVS)
		}
		empty := collectStatic(staticOptions{Root: t.TempDir(), Role: "exit", PageSize: 4096, Now: at})
		if empty.IPVS.Present || empty.IPVS.Status != "not present (IPVS not loaded)" || empty.Host.MemTotalBytes != -1 || len(empty.Interfaces) != 0 {
			t.Errorf("empty root %+v %+v", empty.IPVS, empty.Host)
		}
	})

	t.Run("hint numbers", func(t *testing.T) {
		hints := map[string][]string{}
		for _, h := range s.Hints {
			hints[h.ID] = append(hints[h.ID], h.Text)
		}
		want := map[string][]string{
			"tcp_mem":   {"TCP may use up to 1536 MB (38% of RAM); pressure (buffer trimming) starts at 512 MB — more than 25% of RAM can go to socket buffers (tcp_mem in 4096-byte pages)"},
			"conntrack": {"conntrack is not loaded: no connection-tracking limit"},
			// hints on per-namespace sysctls: TestLimitsAtAGlanceUseProcessNetns
			"interfaces":     {"eth0: 10000 Mbit/s, MTU 1500, 2 rx / 2 tx queues", "lo: speed unknown, MTU 65536, 1 rx / 1 tx queues"},
			"process_memory": {"proxyd (pid 1234) container memory limit: 1074 MB (memory.max)", "proxyd (pid 5678) container memory: unlimited (no memory.max in its cgroup)"},
		}
		if !asRoot {
			want["process_open_files"] = []string{"proxyd (pid 1234) may open 65536 files = at most about 65536 sockets (hard limit 1048576)", "proxyd (pid 5678) open-files limit: needs root"}
		}
		for id, lines := range want {
			if strings.Join(hints[id], "\n") != strings.Join(lines, "\n") {
				t.Errorf("hint %s:\n got %q\nwant %q", id, hints[id], lines)
			}
		}
		// A conntrack value is explained with its number.
		os.MkdirAll(filepath.Join(root, "proc/sys/net/netfilter"), 0o755)
		os.WriteFile(filepath.Join(root, "proc/sys/net/netfilter/nf_conntrack_max"), []byte("262144\n"), 0o644)
		ct := collectStatic(staticOptions{Root: root, Role: "worker", PageSize: 4096, Now: at})
		if r := ct.sysctl("net.netfilter.nf_conntrack_max"); r.Value != "262144" {
			t.Errorf("conntrack %+v", r)
		}
		for _, h := range ct.Hints {
			if h.ID == "conntrack" && h.Text != "the connection tracker can track at most 262144 connections at once (beyond that new connections are dropped)" {
				t.Errorf("conntrack hint %q", h.Text)
			}
		}
	})

	t.Run("files and Markdown", func(t *testing.T) {
		dir := t.TempDir()
		jp, mp, err := writeStatic(dir, s, at)
		if err != nil || filepath.Base(jp) != "inspect-static-worker-worker-1-20261127T143000Z.json" || filepath.Base(mp) != "inspect-static-worker-worker-1-20261127T143000Z.md" {
			t.Fatalf("files %s %s %v", jp, mp, err)
		}
		b, _ := os.ReadFile(jp)
		var back StaticSnapshot
		if err := json.Unmarshal(b, &back); err != nil || back.SchemaVersion != 1 || back.Kind != "static" || back.Role != "worker" || back.Hostname != "worker-1" {
			t.Fatalf("JSON %v %+v", err, back.InspectHeader)
		}
		md, _ := os.ReadFile(mp)
		for _, w := range []string{"# inspect static — worker-1 (worker)", "## Host", "## Limits at a glance", "## Sysctls", "| name | value | meaning |",
			"| net.netfilter.nf_conntrack_max | _not present_ |", "## Interfaces", "| eth0 | 10000 | 1500 | 1000 | 2/2 |", "## Processes", "| proxyd | 1234 |", "## IPVS",
			"- present: 2 virtual services"} {
			if !strings.Contains(mdUnpad(string(md)), w) {
				t.Errorf("Markdown lacks %q", w)
			}
		}
	})

	t.Run("command line", func(t *testing.T) {
		if code := runInspect([]string{"static"}, io.Discard, io.Discard); code != exitUsage {
			t.Errorf("missing --role: exit %d", code)
		}
		if code := runInspect([]string{"static", "--role", "boss"}, io.Discard, io.Discard); code != exitUsage {
			t.Errorf("bad role: exit %d", code)
		}
		var errOut strings.Builder
		code := runInspect([]string{"static", "--role", "worker", "--root", root, "--results-dir", t.TempDir()}, io.Discard, &errOut)
		if runtime.GOOS == "linux" {
			if code != exitPass {
				t.Errorf("linux: exit %d: %s", code, errOut.String())
			}
		} else if code != exitUsage || !strings.Contains(errOut.String(), "works only on Linux") {
			t.Errorf("non-Linux: exit %d %q", code, errOut.String())
		}
	})
}

// The netns reader is injectable: on a live host it joins the namespace with
// setns; here a fake stands in and must be used for own-netns processes only.
func TestInspectStaticNetnsReaderInjected(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "inspect"))
	var calls []int
	fake := func(pid int, names []string) []SysctlReading {
		calls = append(calls, pid)
		out := netnsStatusAll(names, readNeedsRoot)
		for i, n := range names {
			switch n {
			case "net.ipv4.ip_local_port_range":
				out[i] = SysctlReading{Name: n, Value: "20000\t20099", Status: readOK}
			case "net.ipv4.ip_local_reserved_ports":
				out[i] = SysctlReading{Name: n, Value: "", Status: readOK}
			}
		}
		return out
	}
	s := collectStatic(staticOptions{Root: root, Role: "worker", Processes: []string{"proxyd"}, PageSize: 4096,
		Now: time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC), NetnsReader: fake})
	if len(calls) != 1 || calls[0] != 1234 {
		t.Fatalf("reader called for %v, want only pid 1234 (own netns)", calls)
	}
	if r := s.Processes[0].netnsSysctl("net.ipv4.tcp_rmem"); r.Status != readNeedsRoot {
		t.Errorf("tcp_rmem %+v, want needs root from the reader (not the fixture file)", r)
	}
	var hint string
	for _, h := range s.Hints {
		if h.ID == "ip_local_port_range" && hint == "" {
			hint = h.Text
		}
	}
	if want := "network namespace of proxyd (pid 1234): 100 local ports (20000-20099) = at most 100 concurrent outbound connections from one source IP to one destination IP:port"; hint != want {
		t.Errorf("hint %q\nwant %q", hint, want)
	}
	md := mdUnpad(renderStaticMarkdown(s))
	if !strings.Contains(md, "Sysctls inside the network namespace of proxyd (pid 1234)") || !strings.Contains(md, "| net.ipv4.ip_local_port_range | 20000 20099 |") {
		t.Errorf("markdown lacks the netns table:\n%s", md)
	}
}

func TestCountReservedPorts(t *testing.T) {
	for _, c := range []struct {
		list   string
		lo, hi int64
		want   int64
	}{
		{"", 1024, 65000, 0},
		{"80,443,10000-10009", 1024, 65000, 10},
		{"30000-30010,30005,29990-30000", 30000, 30005, 6}, // overlaps counted once, clipped to the range
		{"bad,5-3,40000", 32768, 60999, 1},
	} {
		if got := countReservedPorts(c.list, c.lo, c.hi); got != c.want {
			t.Errorf("countReservedPorts(%q, %d, %d) = %d, want %d", c.list, c.lo, c.hi, got, c.want)
		}
	}
}

func TestInspectorPathHostProcNetUsesThreadSelf(t *testing.T) {
	host := inspector{root: "/"}
	if got := host.path("/proc/net/ip_vs"); got != "/proc/thread-self/net/ip_vs" {
		t.Errorf("host /proc/net/ip_vs -> %q", got)
	}
	if got := host.path("/proc/1234/net/netstat"); got != "/proc/1234/net/netstat" {
		t.Errorf("per-pid path rewritten: %q", got)
	}
	fixture := inspector{root: "/fx"}
	if got := fixture.path("/proc/net/ip_vs"); got != filepath.Join("/fx", "proc/net/ip_vs") {
		t.Errorf("fixture /proc/net/ip_vs -> %q", got)
	}
}

// /proc/PID/comm holds at most 15 bytes: a longer --process name matches on
// its first 15 bytes, confirmed by the argv[0] base name (pid 2002 shares the
// truncated comm but is another program). A name that matches nothing is
// said out loud in both snapshots and in the report.
func TestInspectProcessNames(t *testing.T) {
	root := filepath.Join("testdata", "inspect-procs")
	names := []string{"tunnel-proxy-worker", "nosuchproc"}
	at := time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC)
	s := collectStatic(staticOptions{Root: root, Role: "worker", Processes: names, PageSize: 4096, Now: at})
	if len(s.Processes) != 1 || s.Processes[0].PID != 2001 || s.Processes[0].Name != "tunnel-proxy-worker" {
		t.Errorf("static processes %+v, want only pid 2001 named tunnel-proxy-worker", s.Processes)
	}
	const missing = "no process named nosuchproc found"
	var hints []string
	for _, h := range s.Hints {
		hints = append(hints, h.Text)
	}
	if !strings.Contains(strings.Join(hints, "\n"), missing) || !strings.Contains(renderStaticMarkdown(s), "- "+missing) {
		t.Errorf("static snapshot is silent about nosuchproc; hints %q", hints)
	}
	d := collectDynamic(dynamicOptions{Root: root, Role: "worker", Processes: names, Now: at, Sleep: func(time.Duration) {}})
	if len(d.Processes) != 1 || d.Processes[0].PID != 2001 || d.Processes[0].Name != "tunnel-proxy-worker" {
		t.Errorf("dynamic processes %+v", d.Processes)
	}
	if md := renderDynamicMarkdown(d); !strings.Contains(md, "- "+missing) {
		t.Errorf("dynamic snapshot is silent about nosuchproc:\n%s", md)
	}
	rep := slowRun(t, 0)
	s.Timestamp = rep.StartedAt.Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	d.Timestamp = rep.StartedAt.Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	d2 := *d
	d2.Timestamp = rep.FinishedAt.Add(time.Minute).UTC().Format(time.RFC3339Nano)
	dir := t.TempDir()
	md, _ := buildReport(t, saveJSON(t, dir, "run.json", rep), saveJSON(t, dir, "static.json", s))
	if !strings.Contains(md, "- "+missing) {
		t.Errorf("report with a static snapshot is silent about nosuchproc:\n%s", md)
	}
	dir = t.TempDir()
	md, _ = buildReport(t, saveJSON(t, dir, "run.json", rep), saveJSON(t, dir, "before.json", d), saveJSON(t, dir, "after.json", &d2))
	if !strings.Contains(md, missing) {
		t.Errorf("report with dynamic snapshots only is silent about nosuchproc:\n%s", md)
	}
	// Both spellings of pid 2001: one entry under its full name, and neither
	// name is "not found" (the 15-byte name also matches pid 2002 by comm).
	both := collectStatic(staticOptions{Root: root, Role: "worker", Processes: []string{"tunnel-proxy-wo", "tunnel-proxy-worker"}, PageSize: 4096, Now: at})
	if len(both.Processes) != 2 || both.Processes[0].PID != 2001 || both.Processes[0].Name != "tunnel-proxy-worker" || len(both.ProcessesNotFound) != 0 {
		t.Errorf("two names for pid 2001: processes %+v, not found %q", both.Processes, both.ProcessesNotFound)
	}
}

// Container limits on cgroup v1, v2 and hybrid hosts. A cgroup that cannot be
// resolved is unknown, never unlimited.
func TestInspectCgroupLimits(t *testing.T) {
	names := []string{"cg-v1", "cg-v1-nolimit", "cg-hybrid", "cg-v2", "cg-gone", "cg-nomem", "cg-v2-named", "cg-v1cpu-v2mem"}
	s := collectStatic(staticOptions{Root: filepath.Join("testdata", "inspect-procs"), Role: "worker", Processes: names, PageSize: 4096, Now: time.Unix(0, 0)})
	want := []struct {
		pid        int
		mem, cpu   string // value, or "(status)"
		memoryHint string
	}{
		{3001, "536870912", "150000 100000", "cg-v1 (pid 3001) container memory limit: 537 MB (memory.limit_in_bytes, cgroup v1)"},
		{3002, "max", "max 100000", "cg-v1-nolimit (pid 3002) container memory: unlimited (memory.limit_in_bytes = no limit, cgroup v1)"},
		{3003, "268435456", "50000 100000", "cg-hybrid (pid 3003) container memory limit: 268 MB (memory.limit_in_bytes, cgroup v1)"},
		{3004, "2147483648", "max 100000", "cg-v2 (pid 3004) container memory limit: 2147 MB (memory.max)"},
		{3005, "(unknown)", "(unknown)", "cg-gone (pid 3005) container memory limit: unknown"},
		{3006, "(unknown)", "(unknown)", "cg-nomem (pid 3006) container memory limit: unknown"},
		// each controller from its own hierarchy: a named v1 hierarchy alone, or v1 cpu next to v2 memory
		{3007, "2147483648", "max 100000", "cg-v2-named (pid 3007) container memory limit: 2147 MB (memory.max)"},
		{3008, "2147483648", "150000 100000", "cg-v1cpu-v2mem (pid 3008) container memory limit: 2147 MB (memory.max)"},
	}
	if len(s.Processes) != len(want) {
		t.Fatalf("processes %+v", s.Processes)
	}
	var memHints []string
	for _, h := range s.Hints {
		if h.ID == "process_memory" {
			memHints = append(memHints, h.Text)
		}
	}
	for i, v := range []string{"v1", "v1", "hybrid", "v2", "v2", "v1", "v2", "v2"} {
		if p := s.Processes[i]; p.CgroupVersion != v {
			t.Errorf("pid %d cgroup version %q, want %s", p.PID, p.CgroupVersion, v)
		}
	}
	if p := s.Processes[0]; p.Cgroup.Value != "/docker/aaa" {
		t.Errorf("v1 cgroup path %q, want the memory controller's /docker/aaa", p.Cgroup.Value)
	}
	d := collectDynamic(dynamicOptions{Root: filepath.Join("testdata", "inspect-procs"), Role: "worker", Processes: []string{"cg-v1", "cg-v1cpu-v2mem"}, Now: time.Unix(0, 0), Sleep: func(time.Duration) {}})
	if len(d.Processes) != 2 || d.Processes[0].MemoryCurrent.Status != "not read (cgroup v1)" || d.Processes[0].CgroupEvents.Status != "not read (cgroup v1)" {
		t.Errorf("dynamic on cgroup v1 must say what it did not read: %+v", d.Processes)
	}
	if len(d.Processes) == 2 && d.Processes[1].CgroupEvents.Status == "not read (cgroup v1)" {
		t.Errorf("dynamic skipped v2 memory of a process whose cpu is in v1: %+v", d.Processes[1])
	}
	for i, w := range want {
		p := s.Processes[i]
		if p.PID != w.pid || readingText(p.MemoryMax) != w.mem || readingText(p.CPUMax) != w.cpu {
			t.Errorf("pid %d: memory %q cpu %q, want %q %q", p.PID, readingText(p.MemoryMax), readingText(p.CPUMax), w.mem, w.cpu)
		}
		if i >= len(memHints) || memHints[i] != w.memoryHint {
			t.Errorf("memory hint %d:\n got %q\nwant %q", i, memHints, w.memoryHint)
		}
	}
}

// Limits at a glance for a process in its own network namespace (Docker) use
// that namespace's values; the host's line stays, marked, only when it differs.
func TestLimitsAtAGlanceUseProcessNetns(t *testing.T) {
	root := copyTree(t, filepath.Join("testdata", "inspect"))
	at := time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC)
	collect := func() *StaticSnapshot {
		return collectStatic(staticOptions{Root: root, Role: "worker", Processes: []string{"proxyd"}, PageSize: 4096, Now: at})
	}
	byID := func(s *StaticSnapshot) map[string][]string {
		m := map[string][]string{}
		for _, h := range s.Hints {
			m[h.ID] = append(m[h.ID], h.Text)
		}
		return m
	}
	const ns = "network namespace of proxyd (pid 1234): "
	s := collect()
	want := map[string][]string{
		"tcp_rmem_wmem": {
			ns + "one connection may buffer up to 2048 KB received and 2048 KB to send; a proxied tunnel uses 2 sockets (client side and upstream), so one tunnel may buffer up to 8192 KB and 1000 tunnels could need up to 8389 MB in the worst case (tcp_mem max is 1536 MB)",
			"host: one connection may buffer up to 6144 KB received and 4096 KB to send; a proxied tunnel uses 2 sockets (client side and upstream), so one tunnel may buffer up to 20480 KB and 1000 tunnels could need up to 20972 MB in the worst case (tcp_mem max is 1536 MB)"},
		"ip_local_port_range": {
			ns + "63977 local ports (1024-65000) minus 10 reserved = at most 63967 concurrent outbound connections from one source IP to one destination IP:port",
			"host: 28232 local ports (32768-60999) = at most 28232 concurrent outbound connections from one source IP to one destination IP:port"},
		"accept_backlog": {
			ns + "a listener can queue at most 1024 accepted and 512 half-open connections in a burst (somaxconn, tcp_max_syn_backlog)",
			"host: a listener can queue at most 4096 accepted and 1024 half-open connections in a burst (somaxconn, tcp_max_syn_backlog)"},
		"slow_start_after_idle": {
			ns + "nothing to note (net.ipv4.tcp_slow_start_after_idle = 0)",
			"host: tcp_slow_start_after_idle = 1: long-lived connections that pause (idle tunnels, paced downloads) restart slow start and are slower right after the pause"},
		"process_local_ports": nil, // folded into ip_local_port_range
	}
	got := byID(s)
	for id, lines := range want {
		if strings.Join(got[id], "\n") != strings.Join(lines, "\n") {
			t.Errorf("hint %s:\n got %q\nwant %q", id, got[id], lines)
		}
	}
	// The report shows the same lines, also for a snapshot whose stored hints
	// predate this (they are worked out again from the readings).
	rep := slowRun(t, 0)
	s.Timestamp = rep.StartedAt.Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	s.Hints = []Hint{{"tcp_rmem_wmem", "stale line"}}
	dir := t.TempDir()
	md, _ := buildReport(t, saveJSON(t, dir, "run.json", rep), saveJSON(t, dir, "static.json", s))
	if !strings.Contains(md, "- "+want["accept_backlog"][0]+"\n- "+want["accept_backlog"][1]+"\n") || strings.Contains(md, "stale line") {
		t.Errorf("report limits at a glance:\n%s", md)
	}
	// Same values inside and outside: one line, no prefix.
	writeFixture(t, root, "proc/1234/root/proc/sys/net/core/somaxconn", "4096\n")
	writeFixture(t, root, "proc/1234/root/proc/sys/net/ipv4/tcp_max_syn_backlog", "1024\n")
	if got := byID(collect())["accept_backlog"]; strings.Join(got, "\n") != strings.TrimPrefix(want["accept_backlog"][1], "host: ") {
		t.Errorf("same values: %q", got)
	}
	// An unreadable value inside the namespace is said, not replaced by the host's.
	if os.Geteuid() != 0 {
		os.Chmod(filepath.Join(root, "proc/1234/root/proc/sys/net/ipv4/tcp_wmem"), 0)
		if got := byID(collect())["tcp_rmem_wmem"]; len(got) != 2 || got[0] != ns+"net.ipv4.tcp_wmem needs root" || !strings.HasPrefix(got[1], "host: ") {
			t.Errorf("unreadable inside the namespace: %q", got)
		}
		// Also when the host has nothing to note.
		writeFixture(t, root, "proc/sys/net/ipv4/tcp_slow_start_after_idle", "0\n")
		os.Chmod(filepath.Join(root, "proc/1234/root/proc/sys/net/ipv4/tcp_slow_start_after_idle"), 0)
		if got := byID(collect())["slow_start_after_idle"]; strings.Join(got, "\n") != ns+"net.ipv4.tcp_slow_start_after_idle needs root" {
			t.Errorf("unreadable inside the namespace, nothing to note on the host: %q", got)
		}
	}
}
