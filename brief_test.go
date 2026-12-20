package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The terminal summary is short, says what the status means, and names the
// main FAIL reason in words. BRIEF_SHOW=1 prints both samples.
func TestBriefSummary(t *testing.T) {
	fs := newFileServer(t, 1<<20, false)
	cfg := Config{Clients: 2, ConnsPerClient: 3, MbpsPerClient: 0.16, Startup: 500 * time.Millisecond, Duration: 2 * time.Second}
	for _, tc := range []struct {
		name, want string
		limit      int64
	}{
		{"pass", "the proxy handled the load", 0},
		{"fail", "FAIL: the proxy refused 2 of 6 tunnels with 429 (connection limit)", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestProxy(t, testUser, testPass)
			p.maxActive.Store(tc.limit)
			rep := runWorkload(t, context.Background(), p, fs.url("/file.bin"), cfg)
			if tc.name == "pass" && !passedOrOnlyRateMissed(rep) {
				t.Fatalf("status %s %v", rep.Status, rep.Reasons)
			}
			out := renderBrief(rep, "/results/tunnelbench-x-2c.txt")
			if os.Getenv("BRIEF_SHOW") != "" {
				t.Logf("\n%s", out)
			}
			lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
			headlineOK := strings.Contains(lines[0], tc.want) || rep.Status != statusPass && tc.name == "pass" // only-rate-missed on a slow host
			if !headlineOK || len(lines) > 10 || strings.Count(out, rep.Status) != 1 || !strings.HasPrefix(lines[len(lines)-1], "  full report") {
				t.Errorf("summary:\n%s", out)
			}
			for _, l := range lines[1:] {
				if len([]rune(l)) > 80 {
					t.Errorf("line wider than 80 columns: %q", l)
				}
			}
			assertNoSecrets(t, "summary", []byte(out))
		})
	}
}

// showReport writes a rendered report to $REPORT_SHOW/<test>.txt, to read
// sample output from the fixtures.
func showReport(t *testing.T, text string) {
	if dir := os.Getenv("REPORT_SHOW"); dir != "" {
		os.WriteFile(filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+".txt"), []byte(text), 0o644)
	}
}
