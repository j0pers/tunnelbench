package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func rateRun(t *testing.T, p *testProxy, url string, args ...string) (*Report, *bytes.Buffer) {
	t.Helper()
	cfg, set, err := parseFlagsSet(append([]string{"--workload", "rate", "--progress-interval", "400ms"}, args...), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	d, err := newDialer(testInputs(t, p, url, testUser, testPass), "")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := newRunner(cfg, d, &out)
	r.kernel = newHealthyKernel()
	r.meta = &RunMeta{Flags: set, Asked: map[string]bool{}, Host: hostInfo(), Tool: toolInfo()}
	return r.Run(context.Background(), nil), &out
}

func mkRateSteps(rates []int, p95s []float64, backlogs []int64) []StepReport {
	var out []StepReport
	for i, rate := range rates {
		w := RateWindowReport{RatePerSec: float64(rate), Seconds: 60, Scheduled: int64(rate * 60), Started: int64(rate*60) - backlogs[i],
			Completed: int64(rate*60) - backlogs[i], Failed: backlogs[i], Backlog: backlogs[i], Errors: map[string]int64{}}
		w.CompletedPerS.P50, w.CompletedPerS.Mean = float64(rate), float64(rate)
		w.LatencyMs.Total = LatencyStats{N: 100, P50: p95s[i] / 2, P95: p95s[i], P99: p95s[i] * 1.5}
		if w.Scheduled > 0 {
			w.ErrorRate = float64(w.Failed) / float64(w.Scheduled)
		}
		out = append(out, StepReport{Step: i + 1, Clients: rate, Complete: true, Rate: &w, Errors: map[string]int64{},
			ErrorRate: StepErrorRate{Rate: w.ErrorRate, Errors: w.Failed, Units: w.Scheduled}})
	}
	return out
}

func TestRateWorkload(t *testing.T) {
	t.Run("short run: achieved = scheduled", func(t *testing.T) {
		p := newTestProxy(t, testUser, testPass)
		fs := newFileServer(t, 64<<10, false)
		before := fs.requests.Load()
		rep, out := rateRun(t, p, fs.url("/file.bin"), "--rate", "40", "--startup", "500ms", "--duration", "2s")
		rt := rep.Rate
		if rt == nil || rep.Run.Workload != workloadRate {
			t.Fatalf("rate section %v", rt)
		}
		if status, _, ok := proxyVerdict(rep); !ok || status != statusPass {
			t.Fatalf("status %s: %v\n%s", rep.Status, rep.Reasons, out.String())
		}
		s := rt.Steady
		// 40/s for 2 s: exactly 80 scheduled starts, all made and completed
		// (a scheduler starved at the very end may miss the last ones).
		if s.Scheduled != 80 || s.Started+s.MissedAtStop != 80 || s.Completed != s.Started || s.Failed != 0 || s.Backlog != 0 || s.ErrorRate != 0 {
			t.Errorf("steady %+v", s)
		}
		if rt.Startup.Scheduled != 20 || rt.Startup.Completed != 20 {
			t.Errorf("startup warm-up %+v", rt.Startup)
		}
		if s.CompletedPerS.Mean < 35 || s.CompletedPerS.Mean > 45 || s.CompletedPerS.P50 < 30 {
			t.Errorf("completed per second %+v", s.CompletedPerS)
		}
		l := s.LatencyMs
		if n := int(s.Started); l.Total.N != n || l.FirstByte.N != n || l.TCPConnect.N != n || l.ProxyHandshake.N != n || l.Total.P50 <= 0 || l.Total.P50 < l.TCPConnect.P50 {
			t.Errorf("latency %+v", l)
		}
		if s.InflightMax < 0 || s.InflightAvg < 0 || !strings.HasPrefix(s.LittlesLaw, "avg in-flight ") || !strings.Contains(s.LittlesLaw, "≈ rate 40/s × avg total latency") {
			t.Errorf("in flight %d/%.1f/%d, %q", s.InflightMin, s.InflightAvg, s.InflightMax, s.LittlesLaw)
		}
		// Every scheduled tunnel was a fresh proxy tunnel with one Range GET; no canary.
		if _, _, connects, _ := p.stats(); int64(connects) != 20+s.Started || fs.requests.Load()-before != 20+s.Started {
			t.Errorf("proxy tunnels %d, file requests %d, want %d", connects, fs.requests.Load()-before, 20+s.Started)
		}
		if rep.Canary.Attempted != 0 || !strings.HasPrefix(rep.Canary.Description, "not run") {
			t.Errorf("canary ran: %+v", rep.Canary)
		}
		c := rep.Criteria
		if c.CustomerCriteriaApplicable || c.ErrorRateUnits != s.Started || c.ErrorRateErrors != 0 || len(c.Violations) != 0 {
			t.Errorf("criteria %+v", c)
		}
		want := "rate: 40/s scheduled, "
		if !strings.HasPrefix(rt.ResultLine, want) || !strings.Contains(rt.ResultLine, "/s completed, total latency p50 ") || !strings.HasSuffix(rt.ResultLine, "errors 0.00%") {
			t.Errorf("result line %q", rt.ResultLine)
		}
		text := renderText(rep)
		wantText := []string{"STATUS: " + rep.Status + "\n" + rt.ResultLine, "rate workload (open loop", "total (from schedule)", "Little's law: avg in-flight"}
		if rep.Status == statusInvalid { // only scheduler lag, checked above
			wantText = append(wantText, "!! the proxy criteria alone gave PASS; the status is INVALID")
		}
		for _, w := range wantText {
			if !strings.Contains(text, w) {
				t.Errorf("text lacks %q", w)
			}
		}
		if !strings.Contains(out.String(), "rate 40/s | in flight") {
			t.Errorf("progress output:\n%s", out.String())
		}
		b, _ := json.Marshal(rep)
		for _, w := range []string{`"rate":{"range_bytes":1024,"max_in_flight":10000`, `"first_byte_from_schedule"`,
			`{"name":"clients","value":0,"source":"not used"}`, `{"name":"rate","value":40,"source":"flag"}`} {
			if !bytes.Contains(b, []byte(w)) {
				t.Errorf("JSON lacks %s", w)
			}
		}
		p.waitLive(t, 0, 2*time.Second)
	})

	t.Run("slow handshakes: generator_backlog and latency from schedule", func(t *testing.T) {
		p := newTestProxy(t, testUser, testPass)
		p.connectDelay.Store(int64(300 * time.Millisecond))
		fs := newFileServer(t, 64<<10, false)
		// 100/s x 0.3 s needs ~30 in flight; the cap of 10 forces backlog.
		rep, _ := rateRun(t, p, fs.url("/file.bin"), "--rate", "100", "--rate-max-inflight", "10", "--startup", "300ms", "--duration", "1s")
		s := rep.Rate.Steady
		if s.Backlog == 0 || s.Errors[catBacklog] != s.Backlog || s.Scheduled != 100 || s.Started+s.Backlog+s.MissedAtStop != s.Scheduled {
			t.Fatalf("steady %+v", s)
		}
		if s.InflightMax != 10 {
			t.Errorf("in flight max %d, want the cap 10", s.InflightMax)
		}
		// Latency counts from the scheduled start, so it includes the 300 ms handshake.
		if s.LatencyMs.Total.P50 < 300 || s.LatencyMs.FirstByte.P50 < 300 || s.LatencyMs.ProxyHandshake.P50 < 290 {
			t.Errorf("latency %+v", s.LatencyMs)
		}
		status, reasons, ok := proxyVerdict(rep)
		if !ok || status != statusFail || len(reasons) == 0 || !strings.Contains(reasons[0], "generator_backlog") || !strings.Contains(reasons[0], "of 100 scheduled") {
			t.Fatalf("status %s %q", rep.Status, rep.Reasons)
		}
	})

	t.Run("stepped: knee by backlog, latency and generator", func(t *testing.T) {
		th := kneeThresholds(Config{Workload: workloadRate, MaxErrorRate: 0.005, KneeLatencyFactor: 2, KneeLatencyFloor: 100 * time.Millisecond})
		steps := mkRateSteps([]int{50, 100, 200, 400}, []float64{40, 60, 90, 120}, []int64{0, 0, 5, 0})
		k := evaluateSteps(steps, th)
		if !k.Found || k.KneeStep != 3 || k.KneeClients != 200 || k.Capacity.Step != 2 || k.Capacity.Clients != 100 {
			t.Fatalf("knee %+v", k)
		}
		want := "100 tunnels/s (100.0/s completed, total latency p95 60 ms) (step 2) — knee at step 3 (200 tunnels/s, fail): generator_backlog 5 > 0"
		if !strings.HasPrefix(kneeLine(k), want) {
			t.Fatalf("knee line\n%q\nwant prefix\n%q", kneeLine(k), want)
		}
		if c := k.Capacity.CanaryP95Ms; c == nil || *c != 60 {
			t.Errorf("capacity p95 %v", c)
		}
		// Total-latency p95 against step 1: limit max(40 x 2, 40 + 100) = 140 ms.
		steps = mkRateSteps([]int{50, 100, 200}, []float64{40, 140, 141}, []int64{0, 0, 0})
		if k := evaluateSteps(steps, th); k.KneeStep != 3 || !strings.Contains(k.Reasons[0], "total latency p95 141 ms > 140 ms") {
			t.Fatalf("latency knee %+v", k)
		}
		// Error rate and generator keep their rules; slow-only rules never apply.
		steps = mkRateSteps([]int{50, 100}, []float64{40, 50}, []int64{0, 0})
		steps[1].ErrorRate.Rate = 0.02
		if k := evaluateSteps(steps, th); k.KneeStep != 2 || !strings.Contains(k.Reasons[0], "error rate 2.00% > 0.50%") || len(k.Reasons) != 1 {
			t.Fatalf("error-rate knee %+v", k)
		}
		steps = mkRateSteps([]int{50, 100}, []float64{40, 50}, []int64{0, 0})
		steps[1].Generator = StepGenerator{Suspect: true, Reasons: []string{"host CPU was 97.0% busy"}}
		if k := evaluateSteps(steps, th); k.KneeResult != stepInvalid {
			t.Fatalf("generator %+v", k)
		}
		steps = mkRateSteps([]int{50, 100, 200}, []float64{40, 50, 60}, []int64{0, 0, 0})
		if k := evaluateSteps(steps, th); k.Found || k.Capacity.Summary != "no knee found; capacity is at least the last step: 200 tunnels/s (200.0/s completed, total latency p95 60 ms) (step 3)" {
			t.Fatalf("all ok %+v", k.Capacity)
		}
	})

	t.Run("stepped real run: drains, per-step results, stop at the knee", func(t *testing.T) {
		p := newTestProxy(t, testUser, testPass)
		p.connectDelay.Store(int64(200 * time.Millisecond))
		fs := newFileServer(t, 64<<10, false)
		// 10/s x 0.2 s = 2 in flight fits the cap of 15; 30/s needs 6, which
		// fits even if a slow CI runner doubles the tunnel time; 200/s needs
		// 40 and hits the cap: generator_backlog, the knee. The scheduling-lag
		// self-check (tested elsewhere) must not turn that fail into invalid.
		rep, out := rateRun(t, p, fs.url("/file.bin"), "--steps", "10,30,200,400", "--step-ramp", "300ms", "--step-duration", "1s",
			"--rate-max-inflight", "15", "--gen-max-sched-lag", "1s")
		if len(rep.Steps) != 4 || rep.Knee == nil {
			t.Fatalf("steps %d knee %v\n%s", len(rep.Steps), rep.Knee, out.String())
		}
		got := []string{rep.Steps[0].Result, rep.Steps[1].Result, rep.Steps[2].Result, rep.Steps[3].Result}
		if strings.Join(got, ",") != "ok,ok,fail,not run" || rep.Knee.KneeStep != 3 || !rep.Knee.StoppedAtKnee {
			t.Fatalf("results %v knee %+v\n%s", got, rep.Knee, out.String())
		}
		if s := rep.Steps[2]; s.Rate == nil || s.Rate.Backlog == 0 || s.Clients != 200 || s.Rate.Scheduled != 200 {
			t.Fatalf("knee step %+v", s.Rate)
		}
		if rep.Status != statusFail || !strings.HasPrefix(rep.Reasons[0], "capacity: 30 tunnels/s (") {
			t.Fatalf("status %s %q", rep.Status, rep.Reasons)
		}
		if !strings.Contains(renderText(rep), "  step   rate/s   scheduled") {
			t.Error("text lacks the rate step table")
		}
	})

	t.Run("selection and questions", func(t *testing.T) {
		for name, args := range map[string][]string{
			"rate missing":     {"--workload", "rate"},
			"rate zero":        {"--workload", "rate", "--rate", "0"},
			"rate too high":    {"--workload", "rate", "--rate", "100001"},
			"rate with slow":   {"--clients", "1", "--workload", "slow", "--rate", "5"},
			"inflight zero":    {"--workload", "rate", "--rate", "5", "--rate-max-inflight", "0"},
			"rate-bytes zero":  {"--workload", "rate", "--rate", "5", "--rate-bytes", "0"},
			"negative max-p99": {"--workload", "rate", "--rate", "5", "--max-p99", "-1s"},
		} {
			if _, err := parseFlags(args, io.Discard); err == nil {
				t.Errorf("%s accepted", name)
			}
		}
		cfg, err := parseFlags([]string{"--workload", "rate", "--rate", "200"}, io.Discard)
		if err != nil || cfg.TotalTunnels() != defaultRateMaxInflight || cfg.RateBytes != 1024 {
			t.Fatalf("rate flags %+v %v", cfg, err)
		}
		if cfg, err := parseFlags([]string{"--workload", "rate", "--steps", "50,100,200,400,800"}, io.Discard); err != nil || cfg.Steps.Max() != 800 {
			t.Fatalf("stepped rate %+v %v", cfg, err)
		}
		// Terminal: one rate question replaces clients, connections and Mbit/s.
		cfg, set, _ := parseFlagsSet([]string{"--workload", "rate"}, io.Discard)
		pr, out := ttyPrompter("250", "", "", "")
		if err := pr.collectWorkload(&cfg, set); err != nil || cfg.Rate != 250 {
			t.Fatalf("questions %q %+v %v", out.String(), cfg, err)
		}
		want := "New tunnels per second: Steady-state duration (default 20m): Startup period (default 30s): Max steady-state error rate (fraction) (default 0.005): "
		if out.String() != want {
			t.Fatalf("questions\n%q\nwant\n%q", out.String(), want)
		}
		if err := cfg.validate(); err != nil {
			t.Fatalf("validate %v", err)
		}
		if _, err := parseWorkload("rate"); err != nil {
			t.Error(err)
		}
	})
}

// Starts that were due when the run stopped but that a late scheduler never
// made count as scheduled and as scheduling lag, so the generator self-check
// sees a scheduler that fell behind at the end; they are not proxy errors.
func TestRateStartsDueAtStopAreCounted(t *testing.T) {
	cfg := Config{Workload: workloadRate, Rate: 100, Startup: 0, Duration: time.Second, RateMaxInflight: 10000, RateBytes: 1024}
	d := &Dialer{ep: Endpoint{ProxyHost: "gw.test", ProxyPort: 3128, DisplayURL: "http://file.test/f.bin"}, red: newRedactor("u", "p")}
	r := newRunner(cfg, d, io.Discard)
	stop := time.Now()
	// The scheduler was starved for the last 100 ms of the window: 10 starts
	// (every 10 ms) were due and none was made when the run stopped.
	at := stop.Add(-100 * time.Millisecond)
	for i, w := range r.sched {
		r.rate.planned[i] = at
		at = at.Add(w.dur)
	}
	r.rate.stopAt.Store(stop.UnixNano())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.runRateScheduler(ctx)

	m := mergeRateStats(r.rate.stats...)
	lag := m.lag
	w := rateWindowReport(m, 100, 1)
	if w.Scheduled != 10 || w.MissedAtStop != 10 {
		t.Errorf("scheduled %d, missed at stop %d; want the 10 starts due before the stop", w.Scheduled, w.MissedAtStop)
	}
	// The generator was late, not the proxy: no failure, no error rate.
	if w.Failed != 0 || w.Backlog != 0 || w.ErrorRate != 0 || len(w.Errors) != 0 {
		t.Errorf("missed starts counted against the proxy: %+v", w)
	}
	if text := renderText(&Report{Rate: &RateReport{Steady: w}}); !strings.Contains(text, "10 scheduled starts were still due when the run stopped") {
		t.Errorf("text report does not mention the missed starts:\n%s", text)
	}
	if p99 := lag.stats().P99; p99 < 85 {
		t.Errorf("lag p99 %.0f ms, want the ~90-100 ms the oldest due starts waited", p99)
	}
}

// A missed start can fall in the next window: when the stop comes after the
// next window began, its first start is due too, even though the current
// window's next tick lies after the stop.
func TestRateMissedCrossesIntoTheNextWindow(t *testing.T) {
	cfg := Config{Workload: workloadRate, Rate: 3, Startup: 900 * time.Millisecond, Duration: time.Second, RateMaxInflight: 10000, RateBytes: 1024}
	d := &Dialer{ep: Endpoint{ProxyHost: "gw.test", ProxyPort: 3128, DisplayURL: "http://file.test/f.bin"}, red: newRedactor("u", "p")}
	r := newRunner(cfg, d, io.Discard)
	if len(r.sched) != 2 || r.sched[0].dur != 900*time.Millisecond {
		t.Fatalf("windows %+v", r.sched)
	}
	t0 := time.Now().Add(-time.Second)
	r.rate.planned[0], r.rate.planned[1] = t0, t0.Add(900*time.Millisecond)
	r.rate.stopAt.Store(t0.Add(950 * time.Millisecond).UnixNano())
	r.rateMissed(0, 2) // startup tick 2 (667 ms) was the next to make
	if a, b := r.rate.stats[0].missed, r.rate.stats[1].missed; a != 1 || b != 1 {
		t.Errorf("missed startup %d, steady %d; want 1 and 1 (ticks at 667 ms and 900 ms, stop at 950 ms)", a, b)
	}
}

// A steady window in which no start was made cannot pass, even when starts
// missed at the stop make Scheduled positive.
func TestRateStatusNeedsAStartedTunnel(t *testing.T) {
	rep := &Report{Rate: &RateReport{Steady: RateWindowReport{Scheduled: 10, MissedAtStop: 10}}}
	if st, reasons := rateStatus(rep, false, true, 0); st != statusFail || len(reasons) == 0 || !strings.Contains(reasons[0], "no tunnel was started during steady state") {
		t.Errorf("status %s %q, want FAIL: no tunnel was started", st, reasons)
	}
}
