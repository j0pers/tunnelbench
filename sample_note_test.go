package main

import (
	"strings"
	"testing"
	"time"
)

// Percentiles computed from a reservoir sample say so wherever they are
// shown: the hold table, every step table, and the result lines the text
// and Markdown reports print.
func TestSampledPercentilesAreMarked(t *testing.T) {
	sampled := LatencyStats{N: 100000, P50: 5, P95: 12, P99: 20, Max: 40, SampledFrom: 900000}
	const note = "from a uniform sample of 100000 of 900000"
	base := func(kind string) *Report {
		rep := synthReport(t, 2, 10*time.Second, func(c, s int) float64 { return 1 })
		rep.Workload.Kind = kind
		return rep
	}
	hold := base(workloadHold)
	hold.Hold = &HoldReport{Startup: HoldPhase{ProbeLatencyMs: LatencyStats{N: 3, P95: 4}}, Steady: HoldPhase{ProbeLatencyMs: sampled}}
	holdSteps := base(workloadHold)
	holdSteps.Steps = []StepReport{{Step: 1, Clients: 1, Probes: &StepProbes{Latency: &sampled}}}
	slowSteps := base(workloadSlow)
	slowSteps.Steps = []StepReport{{Step: 1, Clients: 1, Canary: StepCanary{Latency: &sampled}}}
	rateSteps := base(workloadRate)
	rateSteps.Steps = []StepReport{{Step: 1, Clients: 10, Rate: &RateWindowReport{LatencyMs: RateLatency{Total: sampled}}}}

	for name, out := range map[string]string{
		"hold table":           renderText(hold),
		"hold step table":      renderText(holdSteps),
		"slow step table":      renderText(slowSteps),
		"rate step table":      renderText(rateSteps),
		"rate result line":     rateResultLine(RateWindowReport{LatencyMs: RateLatency{Total: sampled}}),
		"Markdown result line": (&combined{Run: hold}).resultLine(),
	} {
		if !strings.Contains(out, note) {
			t.Errorf("%s does not say its percentiles are sampled:\n%s", name, out)
		}
	}
	if out := renderText(base(workloadSlow)); strings.Contains(out, "uniform sample") {
		t.Errorf("an unsampled report mentions a sample:\n%s", out)
	}
}
