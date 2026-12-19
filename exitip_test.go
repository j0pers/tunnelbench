package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// exitIPServer answers every request with body; hits counts requests.
func exitIPServer(t *testing.T, body string) (*httptest.Server, *atomic.Int64) {
	var hits atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

func TestPreflightExitIP(t *testing.T) {
	p := newTestProxy(t, testUser, testPass)
	fs := newFileServer(t, 1<<20, false)
	in := testInputs(t, p, fs.url("/file.bin"), testUser, testPass)
	withCheck := func(t *testing.T, srvURL, expect string) *Dialer {
		t.Helper()
		d, err := newDialer(in, "")
		if err != nil {
			t.Fatal(err)
		}
		u, ips, err := parseExitIPFlags(srvURL, expect, false)
		if err != nil {
			t.Fatal(err)
		}
		xin := in
		xin.FileURL = u
		xd, err := newDialer(xin, "")
		if err != nil {
			t.Fatal(err)
		}
		d.exitIP = &exitIPCheck{d: xd, expect: ips}
		return d
	}
	t.Run("off by default: the exit-IP server is never contacted", func(t *testing.T) {
		_, hits := exitIPServer(t, "203.0.113.7\n")
		d, _ := newDialer(in, "")
		pf, err := preflight(context.Background(), d)
		if err != nil || pf.ExitIP != "" || hits.Load() != 0 {
			t.Fatalf("exit IP %q, err %v, hits %d", pf.ExitIP, err, hits.Load())
		}
	})
	t.Run("observed and recorded", func(t *testing.T) {
		s, hits := exitIPServer(t, "203.0.113.7\n")
		_, _, before, _ := p.stats()
		pf, err := preflight(context.Background(), withCheck(t, s.URL+"/ip", ""))
		if err != nil || pf.ExitIP != "203.0.113.7" || hits.Load() != 1 {
			t.Fatalf("exit IP %q, err %v, hits %d", pf.ExitIP, err, hits.Load())
		}
		if _, _, after, _ := p.stats(); after-before < 2 { // file + exit IP, both through the proxy
			t.Errorf("%d tunnels through the proxy, want the exit-IP request among them", after-before)
		}
	})
	t.Run("expected list matches", func(t *testing.T) {
		s, _ := exitIPServer(t, "2001:db8::7")
		pf, err := preflight(context.Background(), withCheck(t, s.URL, "198.51.100.1, 2001:DB8:0::7"))
		if err != nil || pf.ExitIP != "2001:db8::7" {
			t.Fatalf("exit IP %q, err %v", pf.ExitIP, err)
		}
	})
	t.Run("mismatch aborts preflight", func(t *testing.T) {
		s, _ := exitIPServer(t, "203.0.113.7")
		_, err := preflight(context.Background(), withCheck(t, s.URL, "198.51.100.1,198.51.100.2"))
		if err == nil || !strings.Contains(err.Error(), "the proxy exits from 203.0.113.7, which is not one of --expect-exit-ip 198.51.100.1,198.51.100.2") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("not an IP", func(t *testing.T) {
		s, _ := exitIPServer(t, "<html>hello</html>")
		if _, err := preflight(context.Background(), withCheck(t, s.URL, "")); err == nil || !strings.Contains(err.Error(), "did not answer with an IP address") {
			t.Fatalf("err %v", err)
		}
	})
}

func TestExitIPFlags(t *testing.T) {
	for _, tc := range []struct {
		url, expect string
		direct      bool
		want        string
	}{
		{"", "203.0.113.7", false, "--expect-exit-ip needs --exit-ip-url"},
		{"ftp://x/ip", "", false, "must be an http:// or https:// URL"},
		{"http://u:p@x/ip", "", false, "without credentials"},
		{"http://x/ip", "203.0.113.7,nope", false, `"nope" is not an IP address`},
		{"http://x/ip", "", true, "a --direct run has no proxy"},
	} {
		if _, _, err := parseExitIPFlags(tc.url, tc.expect, tc.direct); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q %q direct=%v: err %v, want %q", tc.url, tc.expect, tc.direct, err, tc.want)
		}
	}
	cfg, err := parseFlags([]string{"--clients", "1", "--exit-ip-url", "http://ip.example.net/", "--expect-exit-ip", "203.0.113.7"}, io.Discard)
	if err != nil || cfg.validate() != nil || cfg.ExitIPURL != "http://ip.example.net/" || cfg.ExpectExitIP != "203.0.113.7" {
		t.Fatalf("cfg %+v, err %v", cfg, err)
	}
	cfg.Direct = true
	if err := cfg.validate(); err == nil {
		t.Error("--exit-ip-url accepted in a --direct run")
	}
}

// The recorded exit IP, the expected list and the exit-IP URL never reach a
// public copy.
func TestRedactExitIP(t *testing.T) {
	dir := t.TempDir()
	rep := map[string]any{
		"tool": "tunnelbench", "status": "PASS",
		"run": map[string]any{"id": "r1", "mode": "proxy", "parameters": []map[string]any{
			{"name": "exit-ip-url", "value": "http://ipcheck.mylab:8080/ip", "source": "flag"},
			{"name": "expect-exit-ip", "value": "203.0.113.7,2a01:4f8:c17:abcd::7", "source": "flag"},
		}},
		"preflight": map[string]any{"exit_ip": "203.0.113.7", "http_status": 206},
	}
	b, _ := json.Marshal(rep)
	in := filepath.Join(dir, "run.json")
	if err := os.WriteFile(in, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	if code := runRedact([]string{in}, &stdout, &stderr); code != exitPass {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	out, err := os.ReadFile(publicName(in))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"203.0.113.7", "2a01:4f8:c17:abcd::7", "ipcheck.mylab", "mylab"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("public copy still contains %q:\n%s", leak, out)
		}
	}
	var pub struct {
		Preflight struct {
			ExitIP string `json:"exit_ip"`
		} `json:"preflight"`
	}
	if json.Unmarshal(out, &pub) != nil || pub.Preflight.ExitIP == "" {
		t.Errorf("exit_ip dropped instead of replaced: %s", out)
	}
}

// The run report (JSON and text) records --exit-ip-url like file_url: no
// query, no fragment, so a token in it is never published.
func TestExitIPURLQueryNotRecorded(t *testing.T) {
	const secret = "s3cr3t-T0KEN"
	rep := synthReportWith(t, 2, 10*time.Second, func(c, s int) float64 { return 1 }, func(r *Runner) {
		r.cfg.ExitIPURL = "http://ip.example.net:8080/ip?token=" + secret + "#frag"
	})
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"json": string(b), "text": renderText(rep)} {
		if strings.Contains(out, secret) || strings.Contains(out, "frag") {
			t.Errorf("%s report contains the --exit-ip-url query or fragment", name)
		}
	}
	got := ""
	for _, p := range rep.Run.Parameters {
		if p.Name == "exit-ip-url" {
			got, _ = p.Value.(string)
		}
	}
	if want := "http://ip.example.net:8080/ip?QUERY-REDACTED"; got != want {
		t.Errorf("exit-ip-url recorded as %q, want %q", got, want)
	}
}
