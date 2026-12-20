package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReportResultsDirWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to any directory")
	}
	base := t.TempDir()
	missing := filepath.Join(base, "a", "results")
	if err := checkWritableDir(missing); err != nil {
		t.Fatalf("missing directory must be created: %v", err)
	}
	if left, _ := os.ReadDir(missing); len(left) != 0 {
		t.Errorf("the check left files behind: %v", left)
	}
	locked := filepath.Join(base, "root-owned")
	if err := os.Mkdir(locked, 0o555); err != nil { // as a sudo run would leave it: not writable for us
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	if err := checkWritableDir(locked); !errors.Is(err, os.ErrPermission) {
		t.Errorf("read-only directory: err = %v, want permission denied", err)
	}
	// main stops before any prompt, so no credentials are typed into a run that cannot report.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	var out, errOut bytes.Buffer
	code := run([]string{"--results-dir", locked, "--clients", "1", "--connections-per-client", "1"}, devNull, &out, &errOut)
	if code != exitUsage || !strings.Contains(errOut.String(), "is not writable") || !strings.Contains(errOut.String(), "no test was started") {
		t.Errorf("exit %d, stderr %q", code, errOut.String())
	}
	if strings.Contains(out.String(), "Proxy host") || strings.Contains(out.String(), "preflight") {
		t.Errorf("prompted or started despite the unwritable directory: %q", out.String())
	}
}

func TestReportWriteFallback(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp) // os.TempDir on unix
	var errOut bytes.Buffer
	calls := []string{}
	write := func(dir string) (string, string, error) {
		calls = append(calls, dir)
		if dir != tmp {
			return "", "", os.ErrPermission
		}
		return filepath.Join(dir, "r.json"), filepath.Join(dir, "r.txt"), nil
	}
	j, _, err := writeWithFallback("/results-owned-by-root", "report", &errOut, write)
	if err != nil || j != filepath.Join(tmp, "r.json") || len(calls) != 2 {
		t.Fatalf("fallback: path %q, err %v, calls %v", j, err, calls)
	}
	if s := errOut.String(); !strings.Contains(s, "writing report to /results-owned-by-root") || !strings.Contains(s, "saved to the temporary directory instead: "+j) {
		t.Errorf("stderr %q", s)
	}
	failing := func(string) (string, string, error) { return "", "", os.ErrPermission }
	if _, _, err := writeWithFallback("/x", "summary", &bytes.Buffer{}, failing); err == nil || !strings.Contains(err.Error(), "fallback") {
		t.Errorf("both failing: err %v", err)
	}
}

// Saved paths are printed in full even when the directory was given
// relative: inspect snapshots, and the temporary-directory fallback with a
// relative TMPDIR.
func TestSavedPathsAreAbsolute(t *testing.T) {
	t.Chdir(t.TempDir())
	now := time.Now()
	for kind, write := range map[string]func() (string, string, error){
		"static": func() (string, string, error) { return writeStatic("results", &StaticSnapshot{}, now) },
		"dynamic": func() (string, string, error) {
			return writeInspect("results", "dynamic", "worker", "h", now, struct{}{}, "")
		},
	} {
		if a, b, err := write(); err != nil || !filepath.IsAbs(a) || !filepath.IsAbs(b) {
			t.Errorf("%s: %q %q %v", kind, a, b, err)
		}
	}
	t.Setenv("TMPDIR", "relative-tmp")
	if err := os.Mkdir("relative-tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	failOnce := func(dir string) (string, string, error) {
		if dir == "unwritable" {
			return "", "", errors.New("boom")
		}
		return filepath.Join(dir, "r.json"), filepath.Join(dir, "r.txt"), nil
	}
	if j, _, err := writeWithFallback("unwritable", "report", io.Discard, failOnce); err != nil || !filepath.IsAbs(j) {
		t.Errorf("fallback path %q %v", j, err)
	}
}
