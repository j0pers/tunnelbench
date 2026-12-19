package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRedactCommand(t *testing.T) {
	dir := t.TempDir()
	rep := slowRun(t, 3)
	rep.Run.Host.Hostname = "gen-pl-prod-01"
	rep.Run.Labels = map[string]string{"worker": "sha256:7ddd0f3e9a1b2c3d4e5f", "exit": "nl-ams-3", "note": "after-tcp-tuning"}
	for i := range rep.Run.Parameters {
		switch rep.Run.Parameters[i].Name {
		case "proxy_host":
			rep.Run.Parameters[i].Value = "gw.acme-proxy.net"
		case "file_url":
			rep.Run.Parameters[i].Value = "https://cdn.files-acme.com:8443/bench/test-100MiB.bin?token=s3cr3tT0ken"
		case "results-dir":
			rep.Run.Parameters[i].Value = "/home/ops/acme-bench/results"
		}
	}
	rep.Target.ProxyHost = "gw.acme-proxy.net"
	rep.Target.FileURL = "https://cdn.files-acme.com:8443/bench/test-100MiB.bin?token=s3cr3tT0ken"
	rep.Preflight = &PreflightInfo{ProxyAddresses: []string{"203.0.113.77", "2a01:4f8:c17:abcd::1"}}
	rep.ErrorSamples["dial_refused"] = []string{"dial tcp 203.0.113.77:20000: connect: connection refused (gw.acme-proxy.net)"}
	start, end := rep.StartedAt, rep.FinishedAt
	root, before, after := diffScenario(t, start.Add(-time.Minute), end.Add(time.Minute))
	labels := &LabelSet{}
	labels.add("exit=nl-ams-3")
	static := collectStatic(staticOptions{Root: root, Role: "worker", Processes: []string{"proxyd"}, Labels: labels, PageSize: 4096, Now: start.Add(-time.Hour)})
	before.Labels = map[string]string{"exit": "nl-ams-3"}

	runPath := saveJSON(t, dir, "run.json", rep)
	files := []string{runPath, saveJSON(t, dir, "static.json", static), saveJSON(t, dir, "before.json", before), saveJSON(t, dir, "after.json", after)}
	buildReport(t, runPath, files[1:]...) // writes out.md from the same JSON
	files = append(files, filepath.Join(dir, "out.md"))
	originals := map[string][]byte{}
	for _, f := range files {
		originals[f], _ = os.ReadFile(f)
	}

	var stdout, stderr bytes.Buffer
	args := append([]string{"--keep-labels", "note", "--write-map"}, files...)
	if code := runRedact(args, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s\nSTDOUT:\n%s", code, stderr.String(), stdout.String())
	}
	secrets := []string{"gen-pl-prod-01", "gw.acme-proxy.net", "cdn.files-acme.com", "s3cr3tT0ken", "token=", "203.0.113.77", "2a01:4f8:c17:abcd::1",
		"7ddd0f3e9a1b2c3d4e5f", "nl-ams-3", "/home/ops", "acme-bench/results", "worker-1", "docker-abc123", root}
	pub := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(publicName(f))
		if err != nil {
			t.Fatalf("no public copy of %s: %v", f, err)
		}
		pub[filepath.Base(f)] = string(b)
		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				t.Errorf("%s still contains %q", publicName(f), s)
			}
		}
		if now, _ := os.ReadFile(f); !bytes.Equal(now, originals[f]) {
			t.Errorf("original %s was modified", f)
		}
		if strings.HasSuffix(f, ".json") && !json.Valid(b) {
			t.Errorf("%s is not valid JSON", publicName(f))
		}
	}
	for _, s := range secrets {
		if strings.Contains(stderr.String(), s) {
			t.Errorf("stderr shows the original %q", s)
		}
	}
	if !strings.Contains(stderr.String(), "redact: replaced ") || !strings.Contains(stderr.String(), "do NOT publish") {
		t.Errorf("stderr:\n%s", stderr.String())
	}

	// Consistent across files: the worker's placeholder is the same in the
	// static and dynamic JSON and in the Markdown.
	var st, dyn struct {
		Hostname string `json:"hostname"`
	}
	json.Unmarshal([]byte(pub["static.json"]), &st)
	json.Unmarshal([]byte(pub["after.json"]), &dyn)
	if !regexp.MustCompile(`^host-\d+$`).MatchString(st.Hostname) || st.Hostname != dyn.Hostname || !strings.Contains(pub["out.md"], "## Server "+st.Hostname+" (worker)") {
		t.Fatalf("worker placeholder static %q dynamic %q", st.Hostname, dyn.Hostname)
	}
	var run struct {
		Run struct {
			ID     string            `json:"run_id"`
			Labels map[string]string `json:"labels"`
			Host   struct {
				Hostname string `json:"hostname"`
			} `json:"generator_host"`
		} `json:"run"`
		Target struct {
			ProxyHost string `json:"proxy_host"`
			FileURL   string `json:"file_url"`
		} `json:"target"`
		Preflight struct {
			Addrs []string `json:"proxy_resolved_addresses"`
		} `json:"preflight"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(pub["run.json"]), &run); err != nil {
		t.Fatal(err)
	}
	if run.Run.ID != rep.Run.ID || run.Status != rep.Status {
		t.Errorf("run id or status changed: %+v", run)
	}
	if !regexp.MustCompile(`^proxy-\d+\.example$`).MatchString(run.Target.ProxyHost) ||
		!regexp.MustCompile(`^https://files-\d+\.example:8443/bench/test-100MiB\.bin$`).MatchString(run.Target.FileURL) {
		t.Errorf("target %+v", run.Target)
	}
	if len(run.Preflight.Addrs) != 2 || !strings.HasPrefix(run.Preflight.Addrs[0], "192.0.2.") || !strings.HasPrefix(run.Preflight.Addrs[1], "2001:db8::") {
		t.Errorf("addresses %v", run.Preflight.Addrs)
	}
	// The same IP inside free text maps to the same placeholder.
	if !strings.Contains(pub["run.json"], "dial tcp "+run.Preflight.Addrs[0]+":20000: connect: connection refused ("+run.Target.ProxyHost+")") {
		t.Errorf("error sample not mapped consistently")
	}
	// --keep-labels: note kept; others redacted; the digest is always redacted.
	if run.Run.Labels["note"] != "after-tcp-tuning" || run.Run.Labels["exit"] != labelRedacted || run.Run.Labels["worker"] != labelRedacted {
		t.Errorf("labels %v", run.Run.Labels)
	}
	if !strings.Contains(pub["out.md"], "exit=<redacted>") || !strings.Contains(pub["out.md"], "note=after-tcp-tuning") || !strings.Contains(pub["out.md"], "worker=<redacted>") {
		t.Errorf("Markdown labels")
	}
	// Kept: numbers, sysctl values, kernel, roles, run id.
	for _, keep := range []string{"93750\\t125000\\t375000", "6.8.0-48-generic", `"role": "worker"`, "AMD EPYC 7B13"} {
		if !strings.Contains(pub["static.json"], keep) {
			t.Errorf("static lost %q", keep)
		}
	}
	if !strings.Contains(pub["out.md"], "TCPRcvQDrop +88628") || !strings.Contains(pub["out.md"], rep.Run.ID) {
		t.Errorf("report lost numbers or run id")
	}
	if !strings.Contains(pub["static.json"], `"value": "/system.slice/docker-ctr-1.scope"`) {
		t.Errorf("container id not replaced:\n%s", pub["static.json"][strings.Index(pub["static.json"], `"cgroup"`):][:120])
	}
	if mp, err := os.ReadFile(filepath.Join(dir, "redact-map.json")); err != nil || !bytes.Contains(mp, []byte("gen-pl-prod-01")) {
		t.Errorf("map file %v", err)
	}

	// Safety check: a planted leak (an original glued into a longer token,
	// which token replacement leaves alone) is caught; the file is named,
	// the value is not, and the leaking copy is removed.
	planted := filepath.Join(dir, "notes.txt")
	os.WriteFile(planted, []byte("bench host was XXgen-pl-prod-01 today\n"), 0o644)
	stderr.Reset()
	code := runRedact([]string{files[0], planted}, &stdout, &stderr)
	if code != exitFail || !strings.Contains(stderr.String(), "LEAK: "+publicName(planted)) || strings.Contains(stderr.String(), "gen-pl-prod-01") {
		t.Fatalf("planted leak: exit %d %q", code, stderr.String())
	}
	if _, err := os.Stat(publicName(planted)); !os.IsNotExist(err) {
		t.Error("the leaking copy was not removed")
	}
	// checkLeaks directly: a value appended after writing is found.
	pubRun := publicName(runPath)
	f, _ := os.OpenFile(pubRun, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString("cdn.files-acme.com")
	f.Close()
	leaked, err := checkLeaks([]string{pubRun}, []*redactMapping{{Category: catURLHost, Original: "cdn.files-acme.com", Placeholder: "files-1.example"}})
	if err != nil || len(leaked) != 1 || leaked[0] != (leak{pubRun, catURLHost}) {
		t.Errorf("checkLeaks %v %v", leaked, err)
	}
	if code := runRedact([]string{pubRun}, &stdout, &stderr); code != exitUsage {
		t.Errorf("redacting a .public file: exit %d", code)
	}
}

// IPv6 in its written forms, including IPv4-mapped and embedded-IPv4 ones,
// is replaced as a whole: no part of the original address survives.
func TestRedactIPv6Forms(t *testing.T) {
	in := filepath.Join(t.TempDir(), "notes.md")
	text := "peer [::ffff:10.1.2.3]:443 refused\n" +
		"mapped ::ffff:192.168.1.1 without brackets\n" +
		"nat64 64:ff9b::10.9.8.7 seen\n" +
		"listen [2001:db8:abcd::1]:8080\n" +
		"link fe80::1%eth0 up\n" +
		"the gateway was 2a01:4f8:c17:abcd::7.\n" +
		"plain 172.16.5.4 too\n"
	if err := os.WriteFile(in, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{in}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	b, err := os.ReadFile(publicName(in))
	if err != nil {
		t.Fatal(err)
	}
	pub := string(b)
	for _, orig := range []string{"10.1.2.3", ".1.2.3", "192.168", "168.1.1", "64:ff9b", "10.9.8.7", "9.8.7", "2001:db8:abcd", "abcd::1",
		"fe80", "2a01:4f8", "c17", "172.16", "16.5.4"} {
		if strings.Contains(pub, orig) {
			t.Errorf("public copy still contains %q:\n%s", orig, pub)
		}
	}
	for _, kept := range []string{"peer [", "]:443 refused", "]:8080", "%eth0 up", "the gateway was ", ".\nplain "} {
		if !strings.Contains(pub, kept) {
			t.Errorf("public copy lost %q:\n%s", kept, pub)
		}
	}
}

// A leaking public copy is removed by its exact path, even when the name
// contains " (", and a failed removal says the file is STILL on disk.
func TestRedactLeakRemoval(t *testing.T) {
	leakyInput := func(t *testing.T, name string) string {
		in := filepath.Join(t.TempDir(), name)
		// "XX10.1.2.3" is one token, so token replacement leaves it alone.
		if err := os.WriteFile(in, []byte("peer 10.1.2.3 and XX10.1.2.3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return in
	}
	t.Run("name with a parenthesis", func(t *testing.T) {
		in := leakyInput(t, "notes (1).md")
		var stdout, stderr bytes.Buffer
		if code := runRedact([]string{in}, &stdout, &stderr); code != exitFail {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		if _, err := os.Stat(publicName(in)); !os.IsNotExist(err) {
			t.Fatalf("leaking copy %s is still on disk (stat: %v); stderr: %s", publicName(in), err, stderr.String())
		}
		if !strings.Contains(stderr.String(), "LEAK: "+publicName(in)) || strings.Contains(stderr.String(), "10.1.2.3") {
			t.Errorf("stderr %q", stderr.String())
		}
	})
	t.Run("removal fails", func(t *testing.T) {
		old := removeFile
		t.Cleanup(func() { removeFile = old })
		removeFile = func(string) error { return os.ErrPermission }
		in := leakyInput(t, "notes.md")
		var stdout, stderr bytes.Buffer
		if code := runRedact([]string{in}, &stdout, &stderr); code != exitFail {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		msg := stderr.String()
		if !strings.Contains(msg, "STILL on disk") || !strings.Contains(msg, publicName(in)) || strings.Contains(msg, "the file was removed") {
			t.Errorf("a failed removal must say the leaking file is still on disk, with its path:\n%s", msg)
		}
	})
}

// Every label value a report writes (formatLabels) is found by redact's
// labelPairs; a kept key stays readable.
func TestFormatLabelsRoundTripsThroughLabelPairs(t *testing.T) {
	labels := map[string]string{"exit": "nl-ams-3", "worker": "sha256:7ddd0f3e", "note": "after-tcp-tuning", "a": "zz9"}
	r := newRedactState([]string{"note"})
	for _, sep := range []string{" ", "  "} {
		out := r.labelPairs("labels: "+formatLabels(labels, sep)+"\n", labels)
		for k, v := range labels {
			want := k + "=" + labelRedacted
			if k == "note" {
				want = k + "=" + v
			}
			if !strings.Contains(out, want) {
				t.Errorf("sep %q: %q lacks %q", sep, out, want)
			}
			if k != "note" && strings.Contains(out, v) {
				t.Errorf("sep %q: value %q of %s survived: %q", sep, v, k, out)
			}
		}
	}
}

// When redact fails after writing some public copies (a later write, or
// the leak check itself), no unchecked copy is left on disk.
func TestRedactFailureLeavesNoUncheckedCopy(t *testing.T) {
	inputs := func(t *testing.T) (string, string) {
		dir := t.TempDir()
		a, b := filepath.Join(dir, "a.md"), filepath.Join(dir, "b.md")
		for _, p := range []string{a, b} {
			if err := os.WriteFile(p, []byte("peer 10.1.2.3\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return a, b
	}
	check := func(t *testing.T, code int, stderr string, copies ...string) {
		t.Helper()
		if code == exitPass {
			t.Errorf("exit %d, want non-zero", code)
		}
		for _, c := range copies {
			if _, err := os.Stat(c); err == nil {
				t.Errorf("unchecked public copy %s left on disk; stderr:\n%s", c, stderr)
			}
			if !strings.Contains(stderr, "removed "+c) {
				t.Errorf("stderr does not say %s was removed:\n%s", c, stderr)
			}
		}
	}
	t.Run("a later write fails", func(t *testing.T) {
		a, b := inputs(t)
		if err := os.Mkdir(publicName(b), 0o755); err != nil { // writing b.public.md fails
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runRedact([]string{a, b}, &stdout, &stderr)
		check(t, code, stderr.String(), publicName(a))
	})
	t.Run("the leak check cannot read a copy", func(t *testing.T) {
		old := readPublic
		t.Cleanup(func() { readPublic = old })
		readPublic = func(p string) ([]byte, error) {
			if strings.HasSuffix(p, "b.public.md") {
				return nil, os.ErrPermission
			}
			return old(p)
		}
		a, b := inputs(t)
		var stdout, stderr bytes.Buffer
		code := runRedact([]string{a, b}, &stdout, &stderr)
		check(t, code, stderr.String(), publicName(a), publicName(b))
	})
}

// A URL with a bracketed IPv6 host is parsed like any other URL: its host
// is replaced and its query never survives, in free text and in the
// exit-ip-url parameter of an older report that recorded it raw.
func TestRedactIPv6URLQuery(t *testing.T) {
	dir := t.TempDir()
	md := filepath.Join(dir, "notes.md")
	text := "exit check http://[2001:db8::5]:8080/ip?token=s3cr3tA, then (https://[2a01:4f8:c17::9]/f.bin?sig=s3cr3tB).\n" +
		"broken http://[2a01:4f8::1?token=s3cr3tD here\n"
	if err := os.WriteFile(md, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	js := filepath.Join(dir, "run.json")
	rep := `{"run": {"id": "r1", "parameters": [{"name": "exit-ip-url", "value": "http://[2a01:4f8:c17::7]:8080/ip?token=s3cr3tC", "source": "flag"}]}}`
	if err := os.WriteFile(js, []byte(rep), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{js, md}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	for _, in := range []string{md, js} {
		b, err := os.ReadFile(publicName(in))
		if err != nil {
			t.Fatal(err)
		}
		pub := string(b)
		for _, leak := range []string{"s3cr3t", "token", "sig=", "2a01:4f8", "2001:db8::5]"} {
			if strings.Contains(pub, leak) {
				t.Errorf("%s still contains %q:\n%s", filepath.Base(in), leak, pub)
			}
		}
		if !strings.Contains(pub, "://[2001:db8::") {
			t.Errorf("%s: IPv6 URL host not replaced by a placeholder:\n%s", filepath.Base(in), pub)
		}
	}
	b, _ := os.ReadFile(publicName(md))
	for _, kept := range []string{":8080/ip, then (https://[", "]/f.bin)."} {
		if !strings.Contains(string(b), kept) {
			t.Errorf("public copy lost %q:\n%s", kept, b)
		}
	}
}

// Every textual form of one address is the same original: the hex
// IPv4-mapped form, upper case and uncompressed IPv6 are replaced by the
// placeholder of the canonical address, and the leak check finds any form.
func TestRedactEveryFormOfAnAddress(t *testing.T) {
	dir := t.TempDir()
	js := filepath.Join(dir, "run.json")
	rep := `{"run": {"id": "r1", "parameters": [{"name": "expect-exit-ip", "value": "::ffff:cb00:7107,2A01:04F8:0C17:ABCD:0:0:0:7", "source": "flag"}]},
 "preflight": {"exit_ip": "203.0.113.7"}}`
	if err := os.WriteFile(js, []byte(rep), 0o644); err != nil {
		t.Fatal(err)
	}
	md := filepath.Join(dir, "notes.md")
	if err := os.WriteFile(md, []byte("exit 2a01:4f8:c17:abcd::7 and ::FFFF:CB00:7107 and ::ffff:203.0.113.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{js, md}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	var all string
	for _, in := range []string{js, md} {
		b, err := os.ReadFile(publicName(in))
		if err != nil {
			t.Fatal(err)
		}
		all += string(b)
	}
	for _, leak := range []string{"cb00", "CB00", "7107", "203.0.113", "2A01", "2a01", "04F8", "abcd", "ABCD"} {
		if strings.Contains(all, leak) {
			t.Errorf("public copies still contain %q:\n%s", leak, all)
		}
	}
	if strings.Count(all, "2001:db8::1") != 2 || strings.Count(all, "192.0.2.1") != 4 {
		t.Errorf("each address should map to one placeholder (2 IPv6, 4 IPv4 forms):\n%s", all)
	}

	// The leak check itself compares addresses, not text.
	out := filepath.Join(dir, "x.public.md")
	if err := os.WriteFile(out, []byte("left over ::ffff:a01:203 and 2001:0DB8:0:0:0:0:0:99\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, orig := range []*redactMapping{
		{Category: catIPv4, Original: "10.1.2.3", Placeholder: "192.0.2.1"},
		{Category: catIPv6, Original: "2001:db8::99", Placeholder: "2001:db8::1"},
	} {
		leaked, err := checkLeaks([]string{out}, []*redactMapping{orig})
		if err != nil || len(leaked) != 1 {
			t.Errorf("leak check missed another form of %s: %v %v", orig.Original, leaked, err)
		}
	}
}

// Path fields keep only their last element, relative or absolute, in the
// field and wherever the same path appears in text.
func TestRedactRelativePaths(t *testing.T) {
	dir := t.TempDir()
	js := filepath.Join(dir, "run.json")
	rep := `{"run": {"id": "r1", "parameters": [
  {"name": "results-dir", "value": "acme-runs/prod-gw/results", "source": "flag"},
  {"name": "baseline", "value": "../acme-direct/direct-run.json", "source": "flag"},
  {"name": "ca-file", "value": "/etc/acme/ca.pem", "source": "flag"},
  {"name": "results-dir", "value": "results", "source": "flag"}]}}`
	if err := os.WriteFile(js, []byte(rep), 0o644); err != nil {
		t.Fatal(err)
	}
	md := filepath.Join(dir, "notes.md")
	if err := os.WriteFile(md, []byte("compared with ../acme-direct/direct-run.json, written to acme-runs/prod-gw/results\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{js, md}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	var all string
	for _, in := range []string{js, md} {
		b, err := os.ReadFile(publicName(in))
		if err != nil {
			t.Fatal(err)
		}
		all += string(b)
	}
	for _, leak := range []string{"acme", "prod-gw", "../"} {
		if strings.Contains(all, leak) {
			t.Errorf("public copies still contain %q:\n%s", leak, all)
		}
	}
	for _, kept := range []string{`"value": "results"`, `"value": "direct-run.json"`, `"value": "ca.pem"`, "compared with direct-run.json, written to results\n"} {
		if !strings.Contains(all, kept) {
			t.Errorf("public copies lack %q:\n%s", kept, all)
		}
	}
}

// redactOne redacts the given JSON and Markdown text together and returns
// both public copies joined, or fails the test if redact did not pass.
func redactOne(t *testing.T, jsonText, mdText string) string {
	t.Helper()
	dir := t.TempDir()
	js, md := filepath.Join(dir, "run.json"), filepath.Join(dir, "notes.md")
	if err := os.WriteFile(js, []byte(jsonText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(md, []byte(mdText), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{js, md}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	var all string
	for _, in := range []string{js, md} {
		b, err := os.ReadFile(publicName(in))
		if err != nil {
			t.Fatal(err)
		}
		all += string(b)
	}
	return all
}

func assertNone(t *testing.T, out string, leaks ...string) {
	t.Helper()
	for _, l := range leaks {
		if strings.Contains(out, l) {
			t.Errorf("public copy still contains %q:\n%s", l, out)
		}
	}
}

// A zone ID in a bracketed host may contain "-" (an interface name).
func TestRedactIPv6ZoneURLQuery(t *testing.T) {
	out := redactOne(t, `{"run": {"id": "r1"}}`, "probe http://[fe80::1%25veth-ab]/ip?token=s3cr3tZ end\n")
	assertNone(t, out, "s3cr3t", "token", "fe80")
}

// A URL that cannot be parsed is replaced whole: its host and user info
// are not known, so nothing of it is kept.
func TestRedactUnparsableURLWhole(t *testing.T) {
	out := redactOne(t, `{"run": {"id": "r1"}}`, "see http://alice:pw@private-host/%zz?token=s3cr3tU end\n")
	assertNone(t, out, "alice", "private-host", "s3cr3t")
	if !strings.Contains(out, "see http://URL-REDACTED end") {
		t.Errorf("unparsable URL not replaced by a marker:\n%s", out)
	}
}

// An address first collected under another category (the proxy host) is
// still found in every textual form.
func TestRedactAddressAcrossCategories(t *testing.T) {
	out := redactOne(t, `{"target": {"proxy_host": "2a01:4f8::7"},
 "run": {"id": "r1", "parameters": [{"name": "expect-exit-ip", "value": "2a01:04f8:0:0:0:0:0:7", "source": "flag"}]}}`,
		"proxy 2A01:4F8:0::7\n")
	assertNone(t, out, "2a01", "2A01", "04f8", "4F8")
	if strings.Count(out, "proxy-1.example") != 3 {
		t.Errorf("every form of the proxy address should become proxy-1.example:\n%s", out)
	}
}

// A Windows path from a report written on Windows keeps only its last
// element on any platform.
func TestRedactWindowsPaths(t *testing.T) {
	out := redactOne(t, `{"run": {"id": "r1", "parameters": [{"name": "ca-file", "value": "C:\\Users\\alice\\ca.pem", "source": "flag"},
 {"name": "results-dir", "value": "results\\", "source": "flag"}]}}`, "ca C:\\Users\\alice\\ca.pem\n")
	assertNone(t, out, "alice", "Users")
	for _, kept := range []string{`"value": "ca.pem"`, `"value": "results"`, "ca ca.pem\n"} {
		if !strings.Contains(out, kept) {
			t.Errorf("public copy lacks %q:\n%s", kept, out)
		}
	}
}

// In a JSON copy an original with "\" or a quote appears JSON-escaped; the
// leak check finds it in that form too.
func TestLeakCheckFindsJSONEscapedOriginals(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		orig *redactMapping
		json string
	}{
		{&redactMapping{Category: catPath, Original: `C:\Users\alice\ca.pem`, Placeholder: "ca.pem"}, `{"ca-file": "C:\\Users\\alice\\ca.pem"}`},
		{&redactMapping{Category: catLabel, Original: `team "blue" rack`, Placeholder: labelRedacted}, `{"labels": {"site": "team \"blue\" rack"}}`},
		{&redactMapping{Category: catLabel, Original: `a<b&c`, Placeholder: labelRedacted}, `{"labels": {"site": "a\u003cb\u0026c"}}`},
	} {
		out := filepath.Join(dir, "x.public.json")
		if err := os.WriteFile(out, []byte(c.json), 0o644); err != nil {
			t.Fatal(err)
		}
		leaked, err := checkLeaks([]string{out}, []*redactMapping{c.orig})
		if err != nil || len(leaked) != 1 {
			t.Errorf("leak check missed %q escaped in JSON: %v %v", c.orig.Original, leaked, err)
		}
	}
}

// inspect writes inspect-<kind>-<role>-<host>-<UTC>.json, and the combined
// report lists those names: the host is replaced inside the name too, and
// the public copy's own file name carries the placeholder, not the host.
func TestRedactHostInSnapshotFileNames(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "inspect-static-worker-gw-ams-3-20261218T154521Z.json")
	if err := os.WriteFile(snap, []byte(`{"kind": "static", "role": "worker", "hostname": "gw-ams-3"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	md := filepath.Join(dir, "report-r1.md")
	text := "| inspect-static-worker-gw-ams-3-20261218T154521Z.json | static | worker | gw-ams-3 |\n" +
		"| inspect-dynamic-worker-gw-ams-3-20261218T160000Z.json | dynamic | worker | gw-ams-3 |\n"
	if err := os.WriteFile(md, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{snap, md}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	pubSnap := filepath.Join(dir, "inspect-static-worker-host-1-20261218T154521Z.public.json")
	for _, p := range []string{pubSnap, publicName(md)} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%v (stdout %s)", err, stdout.String())
		}
		if strings.Contains(string(b), "gw-ams") {
			t.Errorf("%s still names the host:\n%s", filepath.Base(p), b)
		}
	}
	b, _ := os.ReadFile(publicName(md))
	if !strings.Contains(string(b), "| inspect-dynamic-worker-host-1-20261218T160000Z.json | dynamic | worker | host-1 |") {
		t.Errorf("file names not rewritten with the host placeholder:\n%s", b)
	}
}

// A host name that itself contains a timestamp is replaced whole: the
// name's own timestamp is the one before the extension.
func TestRedactSnapshotHostThatLooksLikeATimestamp(t *testing.T) {
	dir := t.TempDir()
	host := "gw-20261217T120000Z-private"
	snap := filepath.Join(dir, "inspect-static-worker-"+host+"-20261218T154521Z.json")
	if err := os.WriteFile(snap, []byte(`{"kind": "static", "role": "worker", "hostname": "`+host+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{snap}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "inspect-static-worker-host-1-20261218T154521Z.public.json") || strings.Contains(stdout.String(), "private.") {
		t.Errorf("public name keeps part of the host: %s", stdout.String())
	}
}

// Two snapshots whose hosts also appear as label values still get two
// public copies with different names: a host is a host, not a label.
func TestRedactSnapshotsNeverShareAPublicName(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run.json")
	if err := os.WriteFile(run, []byte(`{"run": {"id": "r1", "labels": {"a": "worker-a", "b": "worker-b"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var snaps []string
	for _, h := range []string{"worker-a", "worker-b"} {
		p := filepath.Join(dir, "inspect-static-worker-"+h+"-20261218T154521Z.json")
		if err := os.WriteFile(p, []byte(`{"kind": "static", "role": "worker", "hostname": "`+h+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		snaps = append(snaps, p)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact(append([]string{run}, snaps...), &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	pubs, _ := filepath.Glob(filepath.Join(dir, "inspect-static-worker-*.public.json"))
	if len(pubs) != 2 {
		t.Errorf("public snapshots %q, want 2 different files", pubs)
	}
	for _, p := range pubs {
		if strings.ContainsAny(filepath.Base(p), "<>") {
			t.Errorf("public name %q is not a plain file name", filepath.Base(p))
		}
	}
}

// Should two inputs still map to one public name, redact refuses before
// writing anything.
func TestRedactRefusesDuplicateOutputs(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "x.json")
	if err := os.WriteFile(a, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{a, a}, &stdout, &stderr); code != exitUsage || !strings.Contains(stderr.String(), "same public copy") {
		t.Errorf("exit %d, stderr %q; want a usage error naming the clash", code, stderr.String())
	}
	if _, err := os.Stat(publicName(a)); err == nil {
		t.Error("a public copy was written despite the clash")
	}
}

// A host may even contain "<timestamp>.json": the name ends only where a
// character inspect never puts in a file name follows (or the text ends).
func TestRedactSnapshotHostThatContainsAnExtension(t *testing.T) {
	dir := t.TempDir()
	host := "gw-20261217T120000Z.json-private"
	snap := filepath.Join(dir, "inspect-static-worker-"+host+"-20261218T154521Z.json")
	if err := os.WriteFile(snap, []byte(`{"kind": "static", "role": "worker", "hostname": "`+host+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	md := filepath.Join(dir, "report-r1.md")
	if err := os.WriteFile(md, []byte("| inspect-static-worker-"+host+"-20261218T154521Z.json | static |\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{snap, md}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	pubs, _ := filepath.Glob(filepath.Join(dir, "inspect-*.public.json"))
	if len(pubs) != 1 || filepath.Base(pubs[0]) != "inspect-static-worker-host-1-20261218T154521Z.public.json" {
		t.Errorf("public snapshot %q keeps part of the host", pubs)
	}
	b, _ := os.ReadFile(publicName(md))
	if string(b) != "| inspect-static-worker-host-1-20261218T154521Z.json | static |\n" {
		t.Errorf("report row: %q", b)
	}
}

// A label value that is also a host gets the host's placeholder in
// "key=value" text too, the same one the JSON copy gets.
func TestRedactHostLabelSamePlaceholderInText(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run.json")
	if err := os.WriteFile(run, []byte(`{"run": {"id": "r1", "labels": {"worker": "worker-a"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "inspect-static-worker-worker-a-20261218T154521Z.json")
	if err := os.WriteFile(snap, []byte(`{"kind": "static", "role": "worker", "hostname": "worker-a"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	md := filepath.Join(dir, "report-r1.md")
	if err := os.WriteFile(md, []byte("- labels: worker=worker-a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRedact([]string{run, snap, md}, &stdout, &stderr); code != exitPass {
		t.Fatalf("redact exit %d: %s", code, stderr.String())
	}
	j, _ := os.ReadFile(publicName(run))
	b, _ := os.ReadFile(publicName(md))
	if !strings.Contains(string(j), `"worker": "host-1"`) || string(b) != "- labels: worker=host-1\n" {
		t.Errorf("JSON %s\ntext %q; want host-1 in both", j, b)
	}
}
