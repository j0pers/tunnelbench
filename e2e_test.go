package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

// binary builds the real executable once so end-to-end tests exercise the
// CLI, prompts, signal handling and report files exactly as shipped.
func binary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		// A prebuilt binary lets the compiled test run where no Go toolchain
		// exists (e.g. a Linux container).
		if p := os.Getenv("PROXY_CAPACITY_BIN"); p != "" {
			binPath, buildErr = filepath.Abs(p) // tests may set cmd.Dir
			return
		}
		dir, err := os.MkdirTemp("", "tunnelbench-e2e")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "tunnelbench")
		if runtime.GOOS == "windows" {
			binPath += ".exe"
		}
		out, err := exec.Command("go", "build", "-tags", "kernelstub", "-o", binPath, ".").CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("go build: %v\n%s", err, out)
			return
		}
		if runtime.GOOS == "darwin" {
			// Local-only workaround: recent macOS kills Go 1.21 binaries whose
			// linker signature it rejects; an ad-hoc re-sign fixes it. Linux
			// builds (the generator host) are unaffected.
			_ = exec.Command("codesign", "-s", "-", "-f", binPath).Run()
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binPath
}

func e2eCommand(t *testing.T, p *testProxy, fileURL, pass, resultsDir string, extra ...string) *exec.Cmd {
	host, port := p.hostPort()
	args := []string{"--clients", "2", "--connections-per-client", "2", "--mbps-per-client", "0.16",
		"--startup", "1s", "--duration", "2s", "--progress-interval", "1s"}
	if resultsDir != "" { // "" leaves the default
		args = append(args, "--results-dir", resultsDir)
	}
	args = append(args, extra...)
	args = append(args, "--proxy-host", host, "--proxy-port", itoa(port), "--proxy-user", testUser, "--file-url", fileURL)
	cmd := exec.Command(binary(t), args...) // stdin is /dev/null: no terminal, nothing asked
	// Environment proxy settings must be ignored by the explicit benchmark path.
	cmd.Env = append(os.Environ(), envPassword+"="+pass,
		"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "ALL_PROXY=http://127.0.0.1:1",
		"http_proxy=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1", "NO_PROXY=127.0.0.1")
	return cmd
}

func assertNoSecrets(t *testing.T, where string, data []byte) {
	t.Helper()
	for _, s := range secretVariants() {
		if bytes.Contains(data, []byte(s)) {
			t.Errorf("%s contains credential variant %q", where, s)
		}
	}
}

func resultFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func readReportJSON(t *testing.T, files map[string][]byte) Report {
	t.Helper()
	for name, b := range files {
		if strings.HasSuffix(name, ".json") {
			var rep Report
			if err := json.Unmarshal(b, &rep); err != nil {
				t.Fatal(err)
			}
			return rep
		}
	}
	t.Fatalf("no JSON report among %d files", len(files))
	return Report{}
}

// Without --results-dir the reports go to ./results in the working
// directory (not next to the binary), and the run ends with their absolute
// paths.
func TestE2EDefaultResultsDirIsWorkingDirectory(t *testing.T) {
	p := newTestProxy(t, testUser, testPass)
	fs := newFileServer(t, 10<<20, false)
	cwd := t.TempDir()
	cmd := e2eCommand(t, p, fs.url("/file.bin"), testPass, "")
	cmd.Dir = cwd
	out, _ := cmd.CombinedOutput()
	files := resultFiles(t, filepath.Join(cwd, "results"))
	if len(files) != 2 {
		t.Fatalf("files in ./results: %d\n%s", len(files), out)
	}
	m := regexp.MustCompile(`full report +(.+)\.txt \(and \.json\)\n`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("no report paths in output\n%s", out)
	}
	for _, path := range []string{string(m[1]) + ".txt", string(m[1]) + ".json"} {
		got, err := os.Stat(path)
		want, err2 := os.Stat(filepath.Join(cwd, "results", filepath.Base(path)))
		if !filepath.IsAbs(path) || err != nil || err2 != nil || !os.SameFile(got, want) {
			t.Errorf("printed path %q is not the absolute path of the file in ./results (%v, %v)", path, err, err2)
		}
	}
}

// CI mode: with no terminal, every value comes from flags and the password
// from TUNNELBENCH_PROXY_PASSWORD or --proxy-password-file. The password
// reaches no output: not the console, the reports, nor redact's public
// copies and map.
func TestE2ENoTerminalTakesFlagsAndEnvironment(t *testing.T) {
	p := newTestProxy(t, testUser, testPass)
	fs := newFileServer(t, 10<<20, false)
	for _, source := range []string{"env", "file"} {
		t.Run(source, func(t *testing.T) {
			dir := t.TempDir()
			cmd := e2eCommand(t, p, fs.url("/file.bin"), testPass, dir)
			if source == "file" {
				pf := filepath.Join(t.TempDir(), "password")
				if err := os.WriteFile(pf, []byte(testPass+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd = e2eCommand(t, p, fs.url("/file.bin"), "", dir, "--proxy-password-file", pf)
			}
			out, err := cmd.CombinedOutput()
			if !bytes.Contains(out, []byte("preflight OK")) || !bytes.Contains(out, []byte("full report  ")) {
				t.Fatalf("run did not complete (%v)\n%s", err, out)
			}
			reports, _ := filepath.Glob(filepath.Join(dir, "tunnelbench-*"))
			red, rerr := exec.Command(binary(t), append([]string{"redact", "--write-map"}, reports...)...).CombinedOutput()
			files := resultFiles(t, dir)
			if rerr != nil || files["redact-map.json"] == nil || len(files) != 5 {
				t.Fatalf("redact: %v, files %d\n%s", rerr, len(files), red)
			}
			assertNoSecrets(t, "run output", out)
			assertNoSecrets(t, "redact output", red)
			for name, b := range files {
				assertNoSecrets(t, name, b)
			}
		})
	}
}

// CI mode: a missing value stops the run before any connection, naming
// the flags to add, instead of waiting for an answer.
func TestE2ENoTerminalMissingValuesFail(t *testing.T) {
	cmd := exec.Command(binary(t), "--clients", "1", "--connections-per-client", "1", "--proxy-host", "127.0.0.1",
		"--results-dir", t.TempDir())
	cmd.Env = append(os.Environ(), envPassword+"=")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	want := "missing: --proxy-port, --proxy-user, TUNNELBENCH_PROXY_PASSWORD or --proxy-password-file, --file-url"
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != exitUsage || !bytes.Contains(out, []byte(want)) || bytes.Contains(out, []byte("preflight")) {
		t.Fatalf("exit %v, want %d and %q\n%s", err, exitUsage, want, out)
	}
}

func TestE2EPassingRunWritesSanitizedReports(t *testing.T) {
	p := newTestProxy(t, testUser, testPass)
	fs := newFileServer(t, 10<<20, false)
	dir := t.TempDir()
	cmd := e2eCommand(t, p, fs.url("/file.bin"), testPass, dir)
	out, err := cmd.CombinedOutput()
	files := resultFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("results: %v (exit: %v)\n%s", files, err, out)
	}
	rep := readReportJSON(t, files)
	// A FAIL exits 1 and is allowed only on payload rate (passedOrOnlyRateMissed).
	var exitErr *exec.ExitError
	if !passedOrOnlyRateMissed(&rep) || (rep.Status == statusPass) != (err == nil) || (err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() != exitFail)) {
		t.Fatalf("status %s %v, exit: %v\n%s", rep.Status, rep.Reasons, err, out)
	}
	assertNoSecrets(t, "stdout/stderr", out)
	for _, want := range []string{"virtual customers          2", "total tunnels 4", "0.160 Mbit/s = 20000 B/s", "preflight OK", " " + rep.Status + ": ", "full report  "} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("output lacks %q", want)
		}
	}
	for name, b := range files {
		assertNoSecrets(t, name, b)
	}
	if rep.Workload.TotalTunnels != 4 || (rep.Status == statusPass && rep.Steady.CustomersSustained != 2) {
		t.Errorf("report: status %s tunnels %d sustained %d", rep.Status, rep.Workload.TotalTunnels, rep.Steady.CustomersSustained)
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "share ONE proxy access") {
		t.Error("report lacks the shared-access statement")
	}
	p.waitLive(t, 0, 2*time.Second) // the process has exited; the proxy sees the last close a moment later
}

func TestE2EInterruptWritesPartialIncompleteReport(t *testing.T) {
	p := newTestProxy(t, testUser, testPass)
	fs := newFileServer(t, 10<<20, false)
	dir := t.TempDir()
	cmd := e2eCommand(t, p, fs.url("/file.bin"), testPass, dir, "--duration", "1m")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var all bytes.Buffer
	sc := bufio.NewScanner(stdout)
	steady := false
	for sc.Scan() {
		all.WriteString(sc.Text() + "\n")
		if !steady && strings.Contains(sc.Text(), "steady 00:01/01:00") {
			steady = true
			cmd.Process.Signal(syscall.SIGINT)
		}
	}
	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	select {
	case err = <-waitErr:
	case <-time.After(20 * time.Second):
		cmd.Process.Kill()
		t.Fatal("process did not exit after SIGINT")
	}
	var ee *exec.ExitError
	if !steady || !errors.As(err, &ee) || ee.ExitCode() != exitInterrupted {
		t.Fatalf("steady=%v exit=%v\n%s%s", steady, err, all.String(), stderr.String())
	}
	assertNoSecrets(t, "output", append(all.Bytes(), stderr.Bytes()...))
	if !strings.Contains(all.String(), "INCOMPLETE: the run was interrupted") {
		t.Errorf("output lacks INCOMPLETE status:\n%s", all.String())
	}
	rep := readReportJSON(t, resultFiles(t, dir))
	if rep.Status != statusIncomplete || !rep.Interrupted || rep.Steady.ActualSeconds <= 0 {
		t.Errorf("partial report: status %s interrupted %v steady %.1fs", rep.Status, rep.Interrupted, rep.Steady.ActualSeconds)
	}
	p.waitLive(t, 0, 2*time.Second)
}

func TestE2EWrongPasswordStopsAtPreflight(t *testing.T) {
	p := newTestProxy(t, testUser, testPass)
	fs := newFileServer(t, 1<<20, false)
	dir := t.TempDir()
	wrong := testPass + "-wrong"
	out, err := e2eCommand(t, p, fs.url("/file.bin"), wrong, dir).CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != exitUsage {
		t.Fatalf("exit %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("407")) || !bytes.Contains(out, []byte("no workload was started")) {
		t.Errorf("output:\n%s", out)
	}
	assertNoSecrets(t, "output", out)
	if bytes.Contains(out, []byte(wrong)) {
		t.Error("output contains the wrong password")
	}
	if fs.requests.Load() != 0 || len(resultFiles(t, dir)) != 0 {
		t.Error("workload or report produced after a failed preflight")
	}
}

func TestE2ERejectsInsufficientFileDescriptorLimit(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", `ulimit -n 64 && exec "$0" --clients 2 --connections-per-client 50`, binary(t))
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != exitUsage || !bytes.Contains(out, []byte("open-files limit too low")) {
		t.Fatalf("exit %v\n%s", err, out)
	}
	if bytes.Contains(out, []byte("Proxy host")) {
		t.Error("prompted for credentials before rejecting the fd limit")
	}
}
