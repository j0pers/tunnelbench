package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// failOnErrors is a healthy 3-customer slow run whose only problem is 3
// steady drops over 150 carried tunnels: 2 % > --max-error-rate 0.5 %.
func failOnErrors(extra func(r *Runner)) func(r *Runner) {
	return func(r *Runner) {
		r.cfg.MaxErrorRate = 0.005
		r.carried = 150
		r.m[phaseSteady].drops = 3
		r.m[phaseSteady].errors = map[string]int64{"body_stall_timeout": 2, "body_truncated": 1}
		if extra != nil {
			extra(r)
		}
	}
}

// (a) A run that fails only on its error rate names the error categories
// and points at a --direct control run; one that fails for other reasons
// too does not get the hint.
func TestErrorRateOnlyFailureHint(t *testing.T) {
	rep := synthReportWith(t, 3, 2*time.Minute, healthy, failOnErrors(nil))
	text := renderText(rep)
	if rep.Status != statusFail || !rep.FailedOnlyOnErrorRate {
		t.Fatalf("status %s, failed only on error rate %v, reasons %q", rep.Status, rep.FailedOnlyOnErrorRate, rep.Reasons)
	}
	for _, want := range []string{
		"failed only on the error rate; steady errors: body_stall_timeout=2, body_truncated=1",
		"tunnelbench --direct",
		"--baseline",
		"--max-error-rate",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	slow := synthReportWith(t, 3, 2*time.Minute, func(c, s int) float64 { return 0.5 }, failOnErrors(nil))
	if slow.Status != statusFail || slow.FailedOnlyOnErrorRate || strings.Contains(renderText(slow), "--baseline") {
		t.Errorf("a run that also misses throughput got the error-rate hint: %q", slow.Reasons)
	}
}

// (b) With a direct baseline of 2.5 % the limit is 0.5 % + 2.5 % = 3 %, so
// the same 2 % run passes, and the report shows both rates and the sum.
func TestErrorRateBaselineRaisesTheLimit(t *testing.T) {
	b := &ErrorBaseline{File: "direct.json", RunID: "run-d", ErrorRate: 0.025, Errors: 25, Units: 1000, Clients: 3}
	rep := synthReportWith(t, 3, 2*time.Minute, healthy, failOnErrors(func(r *Runner) { r.cfg.baseline = b }))
	if rep.Status != statusPass || rep.Criteria.ErrorBaseline == nil || math.Abs(rep.Criteria.errorLimit()-0.03) > 1e-12 {
		t.Fatalf("status %s, reasons %q, baseline %+v", rep.Status, rep.Reasons, rep.Criteria.ErrorBaseline)
	}
	text := renderText(rep)
	for _, want := range []string{
		"error rate 2.000% vs direct baseline 2.500% (25 errors / 1000 units, direct.json, run run-d)",
		"limit 3.000% (--max-error-rate 0.500% + direct baseline 2.500%)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	js, _ := json.Marshal(rep)
	if !strings.Contains(string(js), `"error_rate_baseline":{"file":"direct.json","run_id":"run-d","error_rate":0.025`) {
		t.Errorf("JSON lacks the baseline: %.300s", js)
	}
	// 4 % is above even the raised limit; the reason names how it is made up.
	worse := synthReportWith(t, 3, 2*time.Minute, healthy, failOnErrors(func(r *Runner) { r.cfg.baseline, r.m[phaseSteady].drops = b, 6 }))
	if worse.Status != statusFail || !strings.Contains(strings.Join(worse.Reasons, "\n"), "threshold 3.000% (--max-error-rate 0.500% + direct baseline 2.500%)") {
		t.Errorf("status %s reasons %q", worse.Status, worse.Reasons)
	}
}

func TestLoadBaseline(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, edit func(r *Report)) string {
		r := Report{Status: statusFail, Run: RunInfo{ID: "run-d", Mode: modeDirect},
			Workload: WorkloadSpec{Kind: workloadSlow, VirtualCustomers: 3},
			Target:   TargetInfo{FileURL: "HTTP://Files.Example:80/big.bin"},
			Criteria: CriteriaReport{ErrorRateEvaluated: true, ErrorRate: 0.02, ErrorRateErrors: 20, ErrorRateUnits: 1000}}
		if edit != nil {
			edit(&r)
		}
		b, _ := json.Marshal(r)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := Config{Workload: workloadSlow, MaxErrorRate: 0.005}
	const url = "http://files.example/big.bin"
	b, err := loadBaseline(write("ok.json", nil), cfg, url)
	if err != nil || b.ErrorRate != 0.02 || b.File != "ok.json" || b.RunID != "run-d" || b.Units != 1000 {
		t.Fatalf("baseline %+v, err %v", b, err)
	}
	for _, tc := range []struct {
		name, want string
		edit       func(r *Report)
		cfg        func(c *Config)
		url        string
	}{
		{name: "proxy run", want: "not a --direct control run", edit: func(r *Report) { r.Run.Mode = "proxy" }},
		{name: "other file", want: "must use the same file URL", url: "http://files.example/other.bin"},
		{name: "other port", want: "must use the same file URL", url: "http://files.example:8080/big.bin"},
		{name: "other workload", want: "error rates of different workloads", cfg: func(c *Config) { c.Workload = workloadRate }},
		{name: "incomplete", want: "status INCOMPLETE", edit: func(r *Report) { r.Status = statusIncomplete }},
		{name: "invalid", want: "status INVALID", edit: func(r *Report) { r.Status = statusInvalid }},
		{name: "stepped", want: "stepped run", edit: func(r *Report) { r.Steps = []StepReport{{Step: 1}} }},
		{name: "direct itself", want: "for proxy runs", cfg: func(c *Config) { c.Direct = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, u := cfg, url
			if tc.cfg != nil {
				tc.cfg(&c)
			}
			if tc.url != "" {
				u = tc.url
			}
			_, err := loadBaseline(write(strings.ReplaceAll(tc.name, " ", "-")+".json", tc.edit), c, u)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err %v, want %q", err, tc.want)
			}
		})
	}
	if err := os.WriteFile(filepath.Join(dir, "x.json"), []byte(`{"tool":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBaseline(filepath.Join(dir, "x.json"), cfg, url); err == nil || !strings.Contains(err.Error(), "not a tunnelbench run report") {
		t.Errorf("err %v", err)
	}
}

// The CLI loads --baseline before any connection and refuses a bad one.
func TestRunRefusesProxyRunAsBaseline(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "proxy.json")
	b, _ := json.Marshal(Report{Status: statusPass, Run: RunInfo{ID: "r1", Mode: "proxy"}, Workload: WorkloadSpec{Kind: workloadSlow}})
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	t.Setenv(envPassword, "p")
	var out, errOut bytes.Buffer
	code := run([]string{"--clients", "1", "--connections-per-client", "1", "--results-dir", dir, "--baseline", p,
		"--proxy-host", "127.0.0.1", "--proxy-port", "1", "--proxy-user", "u", "--file-url", "http://127.0.0.1:1/f.bin"}, stdin, &out, &errOut)
	if code != exitUsage || !strings.Contains(errOut.String(), "is a proxy run, not a --direct control run") || strings.Contains(out.String(), "preflight") {
		t.Errorf("exit %d\nstdout %s\nstderr %s", code, out.String(), errOut.String())
	}
}

// With --baseline, max_error_rate stays the flag value in every JSON object;
// the baseline and the limit actually applied have their own fields. A
// report written before that, whose knee threshold held the raised limit in
// max_error_rate, still evaluates the same.
func TestErrorRateLimitFieldsKeepOneMeaning(t *testing.T) {
	cfg, err := parseFlags([]string{"--steps", "2,4", "--step-ramp", "1s", "--step-duration", "2s"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cfg.baseline = &ErrorBaseline{ErrorRate: 0.025}
	r := newRunner(cfg, &Dialer{red: newRedactor("u", "p")}, io.Discard)
	r.t0 = time.Now()
	for i := range r.sched {
		r.wins[i].reached, r.wins[i].complete, r.wins[i].start, r.wins[i].end = true, true, r.t0, r.t0.Add(time.Second)
		r.wm[i].attempts, r.wm[i].failures = 100, 2 // 2 %: above the flag, below flag + baseline
	}
	steps := r.stepReportsUpTo(r.snapshotSlotDowns(r.t0.Add(time.Hour)), len(r.sched)-1, false)
	th := kneeThresholds(cfg)
	evaluateSteps(steps, th)
	crit := synthReportWith(t, 3, 2*time.Minute, healthy, func(r *Runner) { r.cfg.baseline, r.cfg.MaxErrorRate = cfg.baseline, cfg.MaxErrorRate }).Criteria
	limits := `"max_error_rate":0.005,"baseline_error_rate":0.025,"effective_max_error_rate":0.03`
	for name, v := range map[string]any{"knee thresholds": th, "step error rate": steps[0].ErrorRate} {
		if js, _ := json.Marshal(v); !strings.Contains(string(js), limits) {
			t.Errorf("%s JSON %s lacks %s", name, js, limits)
		}
	}
	if js, _ := json.Marshal(crit); !strings.Contains(string(js), `"max_error_rate":0.005,`) || !strings.Contains(string(js), `"effective_max_error_rate":0.03`) {
		t.Errorf("criteria JSON %s", js)
	}
	if steps[0].ErrorRate.Exceeded || strings.Contains(strings.Join(steps[0].ResultReasons, " "), "error rate") {
		t.Errorf("2 %% must pass a 3 %% limit: %+v %q", steps[0].ErrorRate, steps[0].ResultReasons)
	}
	// An older knee threshold: max_error_rate was the limit applied, no baseline field.
	var old KneeThresholds
	if err := json.Unmarshal([]byte(`{"workload":"slow","max_error_rate":0.03}`), &old); err != nil {
		t.Fatal(err)
	}
	s := StepReport{Complete: true, ErrorRate: StepErrorRate{Rate: 0.031}}
	evaluateStep(&s, nil, old)
	if want := "error rate 3.10% > 3.00%"; len(s.ResultReasons) == 0 || s.ResultReasons[0] != want {
		t.Errorf("older threshold reasons %q, want %q first", s.ResultReasons, want)
	}
}

// The limit used for verdicts is the exact sum: a rate equal to the flag
// passes (only the JSON value of the sum is rounded).
func TestErrorLimitIsNotRounded(t *testing.T) {
	const third = 1.0 / 3
	if got := errorLimit(third, nil); got != third {
		t.Errorf("errorLimit(1/3, no baseline) = %v, want %v", got, third)
	}
	s := StepReport{Complete: true, ErrorRate: StepErrorRate{Rate: 1.0 / 3}}
	evaluateStep(&s, nil, KneeThresholds{Workload: workloadSlow, MaxErrorRate: third})
	if len(s.ResultReasons) != 0 && strings.HasPrefix(s.ResultReasons[0], "error rate") {
		t.Errorf("a rate equal to the limit failed: %q", s.ResultReasons)
	}
}
