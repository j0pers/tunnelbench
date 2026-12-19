package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// diffScenario returns before/after dynamic snapshots of the fixture worker:
// TCPRcvQDrop and memory pressures grow in the worker's netns, its cgroup
// OOM-kills, retransmits grow, two host counters reset and pid 5678
// restarts as 6000.
func diffScenario(t *testing.T, beforeAt, afterAt time.Time) (string, *DynamicSnapshot, *DynamicSnapshot) {
	t.Helper()
	root := copyTree(t, filepath.Join("testdata", "inspect"))
	before := dynamicOf(t, root, beforeAt)
	netstat := "TcpExt: RcvPruned TCPOFODrop TCPTimeouts TCPMemoryPressures TCPMemoryPressuresChrono TCPRcvQDrop ListenOverflows ListenDrops\n" +
		"TcpExt: 0 3 %d %d 40 %d 0 0\n"
	writeFixture(t, root, "proc/1234/net/netstat", sprintf(netstat, 3, 4, 88728))
	writeFixture(t, root, "proc/net/netstat", sprintf(netstat, 5, 0, 0))
	writeFixture(t, root, "sys/fs/cgroup/system.slice/docker-abc123.scope/memory.events", "oom 1\noom_kill 1\n")
	snmp, _ := os.ReadFile(filepath.Join(root, "proc/net/snmp"))
	writeFixture(t, root, "proc/net/snmp", strings.Replace(string(snmp), " 900000 180000 55 ", " 950000 190000 80 ", 1))
	if err := os.Rename(filepath.Join(root, "proc/5678"), filepath.Join(root, "proc/6000")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root, "proc/stat", "cpu  1000 0 500 8000 100 0 0 50 0 0\n")
	return root, before, dynamicOf(t, root, afterAt)
}

func TestDiffSeverityOrdering(t *testing.T) {
	_, before, after := diffScenario(t, dynAt, dynAt.Add(10*time.Minute))
	d, err := diffDynamic(before, after, dynAt)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"critical: proxyd restarted: pid 5678 -> 6000",
		"critical: oom +1 in proxyd cgroup",
		"critical: oom_kill +1 in proxyd cgroup",
		"warning: RcvPruned reset in host",
		"warning: TCPMemoryPressuresChrono +40 in host",
		"warning: TCPTimeouts reset in host",
		"warning: TCPMemoryPressures +3 in netns of proxyd (pid 1234)",
		"warning: TCPRcvQDrop +88628 in netns of proxyd (pid 1234)",
		"info: RetransSegs +25 in host",
	}
	if len(d.WhatGrew) != len(want) {
		t.Fatalf("what grew:\n%s", strings.Join(d.WhatGrew, "\n"))
	}
	for i, w := range want {
		if !strings.HasPrefix(d.WhatGrew[i], w) {
			t.Errorf("entry %d = %q, want prefix %q", i, d.WhatGrew[i], w)
		}
	}
	for name, def := range map[string]int{"TcpExt.ListenOverflows": sevCritical, "softnet.dropped": sevCritical, "rx_dropped": sevCritical,
		"tx_errors": sevCritical, "TcpExt.TCPOFODrop": sevWarning, "Tcp.AttemptFails": sevInfo, "Tcp.EstabResets": sevInfo, "TcpExt.TCPTimeouts": sevInfo} {
		if problemCounters[name].Severity != def {
			t.Errorf("%s severity %d, want %d", name, problemCounters[name].Severity, def)
		}
	}
}

// slowRun is a finished slow run (synthetic) with body stalls; its window is
// t0 .. t0+30s+2m (synthReport's 30 s startup).
func slowRun(t *testing.T, stalls int64) *Report {
	t.Helper()
	rep := synthReport(t, 2, 2*time.Minute, healthy)
	rep.Steady.Errors["body_stall_timeout"] = stalls
	return rep
}

func saveJSON(t *testing.T, dir, name string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func buildReport(t *testing.T, run string, inspects ...string) (string, string) {
	t.Helper()
	args := []string{"--run", run, "--out", filepath.Join(filepath.Dir(run), "out.md")}
	for _, f := range inspects {
		args = append(args, "--inspect", f)
	}
	var out, errOut strings.Builder
	if code := runReport(args, &out, &errOut); code != exitPass {
		t.Fatalf("report exit %d: %s", code, errOut.String())
	}
	md, _ := os.ReadFile(filepath.Join(filepath.Dir(run), "out.md"))
	return string(md), out.String()
}

func TestCombinedReport(t *testing.T) {
	rep := slowRun(t, 12)
	start, end := rep.StartedAt, rep.FinishedAt
	root, before, after := diffScenario(t, start.Add(-time.Minute), end.Add(time.Minute))
	dir := t.TempDir()
	workerStatic := collectStatic(staticOptions{Root: root, Role: "worker", Processes: []string{"proxyd"}, PageSize: 4096, Now: start.Add(-time.Hour)})
	exitStatic := collectStatic(staticOptions{Root: root, Role: "exit", PageSize: 4096, Now: start.Add(-time.Hour)})
	exitStatic.Hostname = "egress-1"
	files := []string{ // any order
		saveJSON(t, dir, "after.json", after), saveJSON(t, dir, "egress-static.json", exitStatic),
		saveJSON(t, dir, "before.json", before), saveJSON(t, dir, "worker-static.json", workerStatic),
	}
	md, stdout := buildReport(t, saveJSON(t, dir, "run.json", rep), files...)
	if !strings.HasPrefix(stdout, md) {
		t.Error("the report was not printed to stdout")
	}
	hint := "possible: stalls likely caused by TCP memory pressure on worker-1 (worker): the generator saw 12 body stalls or truncations; TCPMemoryPressures +3 in netns of proxyd (pid 1234), TCPRcvQDrop +88628 in netns of proxyd (pid 1234)"
	if !strings.Contains(md, "- "+hint) {
		t.Fatalf("TCP-memory hint missing:\n%s", md)
	}
	if !strings.Contains(md, "- possible: a process on worker-1 (worker) was killed or restarted during the test: proxyd restarted (pid 5678 -> 6000); oom_kill +1 in proxyd cgroup") {
		t.Errorf("restart hint missing")
	}
	order := []string{"# tunnelbench report — " + rep.Run.ID, "## Summary", "## Possible bottlenecks", "## Test setup", "## Generator health",
		"## Server worker-1 (worker)", "### Limits at a glance", "### What grew", "### Key gauges", "## Server egress-1 (exit)", "## Results detail", "## Data sources"}
	last := -1
	for _, h := range order {
		i := strings.Index(md, h)
		if i <= last {
			t.Fatalf("section %q out of order (at %d after %d)", h, i, last)
		}
		last = i
	}
	for _, w := range []string{
		"- **status: PASS — but 3 critical server events (worker-1: proxyd restarted, oom +1, oom_kill +1)** — workload slow, mode proxy",
		"- server events: 3 critical, 5 warning", "- achieved ", "pass criteria (every customer", "| clients | 2 |",
		"- critical: oom_kill +1 in proxyd cgroup", "| before.json | dynamic | worker | worker-1 |", "| run.json | run | generator |",
		"- warning: egress-1 (exit): no dynamic snapshots and no diff"} {
		if !strings.Contains(mdUnpad(md), w) {
			t.Errorf("report lacks %q", w)
		}
	}
	ds := mdUnpad(md[strings.Index(md, "## Data sources"):])
	var rows []string
	for _, line := range strings.Split(ds, "\n") {
		if strings.HasPrefix(line, "| ") && !strings.HasPrefix(line, "| file ") && !strings.HasPrefix(line, "| -") {
			rows = append(rows, strings.Split(line, " | ")[0][2:])
		}
	}
	if strings.Join(rows, ",") != "run.json,worker-static.json,before.json,after.json,egress-static.json" {
		t.Errorf("data sources order %v", rows)
	}
	if strings.Contains(md, "warning: worker-1") {
		t.Errorf("unexpected pairing warning for the complete worker:\n%s", md)
	}
	for _, secret := range []string{"hunter2SecretXYZ", "AKIAsuperSecretKey123", "pw-DbSecret9", "tok-SecretABC", "PROXY_PASSWORD", testPass} {
		if strings.Contains(md, secret) {
			t.Errorf("report contains %q", secret)
		}
	}
	// A given diff JSON is used as is; default output next to the run file.
	d, _ := diffDynamic(before, after, end)
	run2 := saveJSON(t, t.TempDir(), "run.json", rep)
	var out strings.Builder
	if code := runReport([]string{"--run", run2, "--inspect", saveJSON(t, filepath.Dir(run2), "d.json", d)}, &out, io.Discard); code != exitPass {
		t.Fatalf("exit %d", code)
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(run2), "report-"+rep.Run.ID+".md")); err != nil || !strings.Contains(string(b), hint) ||
		!strings.Contains(string(b), "worker-1 (worker): no static snapshot") {
		t.Fatalf("default output with a diff JSON: %v", err)
	}
	// No findings: the explicit "nothing detected" line.
	quiet, _ := buildReport(t, saveJSON(t, t.TempDir(), "run.json", slowRun(t, 0)))
	if !strings.Contains(quiet, "- no server-side bottleneck detected in the collected data") || !strings.Contains(quiet, "- **status: PASS** — workload slow") ||
		!strings.Contains(quiet, "- server events: 0 critical, 0 warning") {
		t.Errorf("quiet report:\n%s", quiet)
	}
	if code := runReport([]string{"--inspect", files[0]}, io.Discard, io.Discard); code != exitUsage {
		t.Errorf("missing --run: exit %d", code)
	}
}

func TestCombinedPairingWarnings(t *testing.T) {
	rep := slowRun(t, 12)
	start, end := rep.StartedAt, rep.FinishedAt
	// The after snapshot was taken 10 s before the run ended; no static at all.
	_, before, after := diffScenario(t, start.Add(-time.Minute), end.Add(-10*time.Second))
	dir := t.TempDir()
	md, _ := buildReport(t, saveJSON(t, dir, "run.json", rep), saveJSON(t, dir, "b.json", before), saveJSON(t, dir, "a.json", after))
	for _, w := range []string{
		"- warning: worker-1 (worker): no static snapshot: limits at a glance and limit-based hints are not available",
		"- warning: worker-1 (worker): the after snapshot (" + after.Timestamp + ") was taken before the run ended (" + end.UTC().Format(time.RFC3339) + ")",
	} {
		if !strings.Contains(md, w) {
			t.Errorf("report lacks %q\n%s", w, md[strings.Index(md, "## Data sources"):])
		}
	}
	// A late before snapshot, and a single snapshot.
	_, late, after2 := diffScenario(t, start.Add(5*time.Second), end.Add(time.Minute))
	md, _ = buildReport(t, saveJSON(t, t.TempDir(), "run.json", rep), saveJSON(t, dir, "late.json", late), saveJSON(t, dir, "a2.json", after2))
	if !strings.Contains(md, "the before snapshot ("+late.Timestamp+") was taken after the run started") {
		t.Errorf("late before not warned")
	}
	md, _ = buildReport(t, saveJSON(t, t.TempDir(), "run.json", rep), saveJSON(t, dir, "one.json", late))
	if !strings.Contains(md, "only one dynamic snapshot ("+late.Timestamp+")") {
		t.Errorf("single snapshot not warned")
	}
}

func TestCombinedInvalidRunFirst(t *testing.T) {
	rep := slowRun(t, 12)
	rep.Status = statusInvalid
	rep.GenHealth.Suspect = true
	rep.GenHealth.Reasons = []string{"host CPU was 97.0% busy on average during steady state (limit 85%)"}
	_, before, after := diffScenario(t, rep.StartedAt.Add(-time.Minute), rep.FinishedAt.Add(time.Minute))
	dir := t.TempDir()
	md, _ := buildReport(t, saveJSON(t, dir, "run.json", rep), saveJSON(t, dir, "b.json", before), saveJSON(t, dir, "a.json", after))
	section := md[strings.Index(md, "## Possible bottlenecks"):strings.Index(md, "## Test setup")]
	lines := strings.Split(strings.TrimSpace(section), "\n")
	if len(lines) < 4 || lines[2] != "- results describe the test bench, not the proxy: the generator self-check was SUSPECT: host CPU was 97.0% busy on average during steady state (limit 85%)" ||
		!strings.Contains(section, "stalls likely caused by TCP memory pressure") {
		t.Fatalf("bottlenecks:\n%s", section)
	}
	if !strings.Contains(md, "- **status: INVALID — but 3 critical server events (worker-1: proxyd restarted, oom +1, oom_kill +1)**") || !strings.Contains(md, "- **SUSPECT**") {
		t.Errorf("status or generator health:\n%s", md[:600])
	}
}

func TestCombinedRepeatSummary(t *testing.T) {
	dir := t.TempDir()
	r1, r2 := slowRun(t, 5), slowRun(t, 7)
	r2.StartedAt, r2.FinishedAt = r1.FinishedAt.Add(time.Minute), r1.FinishedAt.Add(4*time.Minute)
	for _, r := range []*Report{r1, r2} {
		saveJSON(t, dir, "tunnelbench-"+r.Run.ID+"-2c.json", r)
	}
	s := &SummaryReport{Tool: "tunnelbench", GroupID: "20260101T000000Z-group1", Status: statusPass, Reasons: []string{}, Notes: []string{},
		Workload: workloadSlow, Mode: modeProxy, Planned: 3, Finished: 3, StartedAt: r1.StartedAt, FinishedAt: r2.FinishedAt.Add(4 * time.Minute),
		Labels: map[string]string{}, ToolVersion: toolInfo(), Runs: []RepeatRow{
			{Run: 1, RunID: r1.Run.ID, Status: statusPass, Report: "tunnelbench-" + r1.Run.ID + "-2c.json"},
			{Run: 2, RunID: r2.Run.ID, Status: statusPass}, // found by its run ID
			{Run: 3, RunID: "20260101T001000Z-gone00", Status: statusPass, Report: "tunnelbench-20260101T001000Z-gone00-2c.json"},
		}}
	_, before, after := diffScenario(t, s.StartedAt.Add(-time.Minute), s.FinishedAt.Add(time.Minute))
	md, _ := buildReport(t, saveJSON(t, dir, "tunnelbench-group1-summary.json", s), saveJSON(t, dir, "b.json", before), saveJSON(t, dir, "a.json", after))
	if !strings.Contains(md, "- possible: stalls likely caused by TCP memory pressure on worker-1 (worker): the generator saw 12 body stalls or truncations") {
		t.Errorf("stalls not summed over the found runs:\n%s", md)
	}
	if !strings.Contains(md, "- warning: repeat run 3 (20260101T001000Z-gone00): its run report was not found in ") {
		t.Errorf("missing run report not warned")
	}
	if !strings.Contains(md, "- group id 20260101T000000Z-group1 (3 of 3 runs)") ||
		!strings.Contains(md, "- time span (UTC): "+s.StartedAt.UTC().Format(time.RFC3339)+" -> "+s.FinishedAt.UTC().Format(time.RFC3339)) {
		t.Errorf("summary block:\n%s", md[:800])
	}
	ds := mdUnpad(md[strings.Index(md, "## Data sources"):])
	i, j, k := strings.Index(ds, "| repeat-summary |"), strings.Index(ds, "| run (repeat 1/3) |"), strings.Index(ds, "| dynamic | worker |")
	if i < 0 || j < 0 || k < 0 || !(i < k && j < k) || !strings.Contains(ds, "| run (repeat 2/3) |") {
		t.Errorf("data sources:\n%s", ds)
	}
}

// Reports written before the rename (tool "proxy-capacity", file prefix
// proxy-capacity-) stay readable by report and its repeat lookup.
func TestCombinedReadsLegacyReports(t *testing.T) {
	dir := t.TempDir()
	r1 := slowRun(t, 4)
	r1.Tool = legacyToolName
	saveJSON(t, dir, legacyToolName+"-"+r1.Run.ID+"-2c.json", r1)
	s := &SummaryReport{Tool: legacyToolName, GroupID: "20260101T000000Z-legacy", Status: statusPass, Reasons: []string{}, Notes: []string{},
		Workload: workloadSlow, Mode: modeProxy, Planned: 1, Finished: 1, StartedAt: r1.StartedAt, FinishedAt: r1.FinishedAt,
		Labels: map[string]string{}, ToolVersion: toolInfo(), Runs: []RepeatRow{{Run: 1, RunID: r1.Run.ID, Status: statusPass}}}
	md, _ := buildReport(t, saveJSON(t, dir, "old-summary.json", s))
	if !strings.Contains(md, "| run (repeat 1/1) |") || strings.Contains(md, "was not found") {
		t.Fatalf("legacy per-run report not found:\n%s", md)
	}
	single, _ := buildReport(t, saveJSON(t, t.TempDir(), "old-run.json", r1))
	if !strings.Contains(single, "# tunnelbench report — "+r1.Run.ID) {
		t.Fatalf("legacy run report not read")
	}
}

// A combined report and its redacted copy carry no local directory: the
// "run report was not found" warning and path parameters name only the
// last element, whether the Markdown is redacted alone or with its JSON.
func TestReportAndRedactKeepNoLocalPaths(t *testing.T) {
	dir := t.TempDir()
	r1 := slowRun(t, 5)
	saveJSON(t, dir, "tunnelbench-"+r1.Run.ID+"-2c.json", r1)
	s := &SummaryReport{Tool: "tunnelbench", GroupID: "20260101T000000Z-group1", Status: statusPass, Reasons: []string{}, Notes: []string{},
		Workload: workloadSlow, Mode: modeProxy, Planned: 2, Finished: 2, StartedAt: r1.StartedAt, FinishedAt: r1.FinishedAt.Add(4 * time.Minute),
		Labels: map[string]string{}, ToolVersion: toolInfo(), Runs: []RepeatRow{
			{Run: 1, RunID: r1.Run.ID, Status: statusPass, Report: "tunnelbench-" + r1.Run.ID + "-2c.json"},
			{Run: 2, RunID: "20260101T001000Z-gone00", Status: statusPass, Report: "tunnelbench-20260101T001000Z-gone00-2c.json"},
		},
		Parameters: []Param{{Name: "results-dir", Value: filepath.Join(dir, "results"), Source: sourceFlag},
			{Name: "ca-file", Value: filepath.Join(dir, "certs", "ca.pem"), Source: sourceFlag}}}
	summary := saveJSON(t, dir, "tunnelbench-group1-summary.json", s)
	md, _ := buildReport(t, summary)
	out := filepath.Join(dir, "out.md")
	if !strings.Contains(md, "its run report was not found in ") {
		t.Fatalf("no missing-report warning:\n%s", md)
	}
	local := []string{dir, filepath.Dir(dir), filepath.Base(filepath.Dir(dir))} // the test's own temp dir names
	for name, files := range map[string][]string{"markdown alone": {out}, "with its JSON": {summary, out}} {
		var stdout, stderr bytes.Buffer
		if code := runRedact(files, &stdout, &stderr); code != exitPass {
			t.Fatalf("%s: redact exit %d: %s", name, code, stderr.String())
		}
		b, err := os.ReadFile(publicName(out))
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range local {
			if strings.Contains(string(b), l) {
				t.Errorf("%s: public report contains %q:\n%s", name, l, b)
			}
		}
	}
}

// Snapshot times keep fractions of a second, so the after-snapshot taken
// 0.1 s after the run is paired, not a much later one; an after-snapshot
// taken long after the run is warned about. Old whole-second files load.
func TestPairSnapshotsAroundRunEnd(t *testing.T) {
	day := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	at := func(h, m, s int, ms int) time.Time {
		return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(s)*time.Second + time.Duration(ms)*time.Millisecond)
	}
	start, end := at(12, 4, 30, 0), at(12, 5, 0, 400)
	root := copyTree(t, filepath.Join("testdata", "inspect"))
	static := collectStatic(staticOptions{Root: root, Role: "worker", Processes: []string{"proxyd"}, PageSize: 4096, Now: at(11, 0, 0, 0)})
	pair := func(snaps ...time.Time) (*combined, *server) {
		c := &combined{Start: start, End: end}
		s := c.server("worker", "worker-1")
		s.statics = append(s.statics, static)
		for _, when := range snaps {
			s.dynamics = append(s.dynamics, dynamicOf(t, root, when))
		}
		c.pair()
		return c, s
	}

	c, s := pair(at(12, 4, 0, 0), at(12, 5, 0, 500), at(12, 20, 0, 0))
	if s.After == nil || !s.After.timestamp().Equal(at(12, 5, 0, 500)) {
		t.Errorf("after = %v, want the snapshot 0.1 s after the run end", s.After)
	}
	if len(c.Warnings) > 0 {
		t.Errorf("warnings: %q", c.Warnings)
	}

	c, s = pair(at(12, 4, 0, 0), at(12, 20, 0, 0))
	if s.After == nil || !s.After.timestamp().Equal(at(12, 20, 0, 0)) {
		t.Fatalf("after = %v, want the 12:20 snapshot", s.After)
	}
	if w := strings.Join(c.Warnings, "\n"); !strings.Contains(w, "worker-1 (worker): the after snapshot (2026-11-27T12:20:00Z) was taken 14m59.6s after the run ended; what grew may include later activity, such as the next test") {
		t.Errorf("no late-snapshot warning: %q", c.Warnings)
	}
	// It names the hints the late snapshot weakens.
	for _, hint := range []string{"link saturation (averaged over the whole snapshot interval, so idle time lowers it and a later, heavier test raises it)",
		"connection-tracking table and open files (read at the after snapshot, not at their peak during the run)"} {
		if w := strings.Join(c.Warnings, "\n"); !strings.Contains(w, hint) {
			t.Errorf("late-snapshot warning does not name %q: %q", hint, c.Warnings)
		}
	}

	for _, old := range []string{"2026-11-27T12:05:00Z", "2026-11-27T12:05:00.5Z"} {
		if ts(old).IsZero() {
			t.Errorf("timestamp %q does not load", old)
		}
	}
}
