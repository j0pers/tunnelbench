package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// renderBrief is the short human summary printed at the end of a run; the
// full report (renderText) goes only to the files. txtPath is "" when the
// report could not be written.
func renderBrief(rep *Report, txtPath string) string {
	var b strings.Builder
	w := rep.Workload
	fmt.Fprintf(&b, "%s %s: %s\n", statusEmoji(rep.Status), rep.Status, briefSentence(rep))
	row := func(label, format string, a ...any) { fmt.Fprintf(&b, "  %-17s%s\n", label, fmt.Sprintf(format, a...)) }

	via := fmt.Sprintf("via %s:%d, %s", rep.Target.ProxyHost, rep.Target.ProxyPort, protocolName(rep.Target.Protocol))
	if rep.Target.Protocol == protoDirect {
		via = "direct to the file server (control run, no proxy)"
	}
	steady := fmtDurationShort(time.Duration(w.SteadySecondsPlanned * float64(time.Second)))
	errs, drops := runErrors(rep), rep.Startup.Drops-rep.Startup.CleanServerCloses+rep.Steady.Drops-rep.Steady.CleanServerCloses
	latNote := ""

	if ks := briefStep(rep); ks != nil { // stepped run: the knee step, or the last measured one
		latNote = " (whole run)"
		unit := fmt.Sprintf("%d clients, %d tunnels", ks.Clients, ks.Tunnels)
		if w.Kind == workloadRate {
			unit = fmt.Sprintf("%d tunnels/s", ks.Clients)
		}
		row("tested", "step %d of %d: %s %s, %s each", ks.Step, len(rep.Steps), unit, via,
			fmtDurationShort(time.Duration(ks.MeasureSeconds*float64(time.Second))))
		switch {
		case ks.Rate != nil:
			row("rate", "%s of %d tunnels/s completed (%.0f%%)", num(ks.Rate.CompletedPerS.Mean), ks.Clients, pct(ks.Rate.CompletedPerS.Mean, float64(ks.Clients)))
		case ks.Throughput != nil:
			row("throughput", "p50 %s Mbit/s (p10 %s)", num(ks.Throughput.Aggregate.P50), num(ks.Throughput.Aggregate.P10))
		case w.Kind != workloadHold:
			row("throughput", "%s of %s Mbit/s (%.0f%%)", num(ks.AchievedMbps), num(ks.TargetMbps), ks.AchievedRatio*100)
		}
		if w.Kind != workloadRate {
			row("live tunnels", "%s of %d on average (min %d)", num(ks.LiveTunnelsAvg), ks.Tunnels, ks.LiveTunnelsMin)
		}
		errs, drops = ks.Errors, ks.Drops
	} else {
		st := rep.Steady
		if rt := rep.Rate; rt != nil {
			row("tested", "%s new tunnels/s %s, steady %s", fmtRate(rt.Steady.RatePerSec), via, steady)
			s := rt.Steady
			row("rate", "%s of %s tunnels/s completed (%.0f%%)", num(s.CompletedPerS.Mean), fmtRate(s.RatePerSec), pct(s.CompletedPerS.Mean, s.RatePerSec))
		} else {
			row("tested", "%d tunnels %s, steady %s", w.TotalTunnels, via, steady)
			switch t := rep.Throughput; {
			case t != nil && t.MinMbps != nil:
				row("throughput", "p50 %s Mbit/s (p10 %s), minimum %s", num(t.Steady.P50), num(t.Steady.P10), num(*t.MinMbps))
			case t != nil:
				row("throughput", "p50 %s Mbit/s (p10 %s)", num(t.Steady.P50), num(t.Steady.P10))
			case rep.Criteria.ThroughputApplicable:
				row("throughput", "%s of %s Mbit/s (%.0f%%)", num(st.AvgMbps), num(w.TotalMbps), st.AchievedRatio*100)
			}
			if st.ActualSeconds > 0 {
				row("live tunnels", "%s of %d on average (min %d)", num(st.LiveTunnelsAvg), w.TotalTunnels, st.LiveTunnelsMin)
			}
		}
	}

	if n := sumErrors(errs); n == 0 {
		row("errors", "none")
	} else {
		row("errors", "%s", errorWords(errs, 3))
	}
	if drops > 0 {
		row("drops", "%d tunnels dropped after opening", drops)
	}
	if h := rep.Hold; h != nil && h.Steady.Probes > 0 {
		l, lat := h.Steady.ProbeLatencyMs, "latency not measured"
		if l.N > 0 {
			lat = fmt.Sprintf("p50 %s, p95 %s", fmtSecs(l.P50), fmtSecs(l.P95))
		}
		row("probes", "%d sent, %d failed, %s", h.Steady.Probes, h.Steady.ProbeFailures, lat)
	}
	if rt := rep.Rate; rt != nil {
		l := rt.Steady.LatencyMs
		if l.Total.N > 0 {
			row("open+GET", "p50 %s, p95 %s (from schedule)", fmtSecs(l.Total.P50), fmtSecs(l.Total.P95))
		}
		if l.FirstByte.N > 0 {
			row("request->headers", "p50 %.0f ms (from schedule)", l.FirstByte.P50)
		}
	} else {
		if l := rep.Latency.TunnelEstablishment.All; l.N > 0 {
			row("tunnel open", "p50 %s, p95 %s%s", fmtSecs(l.P50), fmtSecs(l.P95), latNote)
		}
		if l := rep.Latency.FirstByte.All; l.N > 0 {
			row("request->headers", "p50 %.0f ms%s", l.P50, latNote)
		}
	}
	if txtPath == "" {
		row("full report", "not saved (see the error above)")
	} else {
		row("full report", "%s (and .json)", txtPath)
	}
	return b.String()
}

func statusEmoji(s string) string {
	switch s {
	case statusPass:
		return "✅"
	case statusFail:
		return "❌"
	case statusInvalid:
		return "⚠️"
	}
	return "⏹️"
}

// briefSentence says in plain words what the status means.
func briefSentence(rep *Report) string {
	k := rep.Knee
	switch rep.Status {
	case statusPass:
		if rep.Target.Protocol == protoDirect {
			return "the file server and this bench handled the load (no proxy involved)"
		}
		if k != nil && k.Capacity.Known {
			if k.Thresholds.Workload == workloadRate {
				return fmt.Sprintf("the proxy handled every step, up to %d tunnels/s", k.Capacity.Clients)
			}
			return fmt.Sprintf("the proxy handled every step, up to %d clients", k.Capacity.Clients)
		}
		return "the proxy handled the load"
	case statusInvalid:
		return "the generator could not keep up, results are not trustworthy"
	case statusIncomplete:
		if rep.Interrupted {
			return "the run was interrupted, results are partial"
		}
		return "the run did not reach a full measurement, there is no verdict"
	}
	// FAIL: the main reason.
	if k != nil && k.Found {
		return fmt.Sprintf("the proxy broke at step %d; it held %s", k.KneeStep, k.Capacity.Summary)
	}
	errs := runErrors(rep)
	top, _ := topError(errs)
	if n, total := rep.Tunnels.NeverEstablished, rep.Workload.TotalTunnels; n > 0 {
		if code, ok := proxyRefusal(top); ok {
			return fmt.Sprintf("the proxy refused %d of %d tunnels with %s", n, total, code)
		}
		if top != "" {
			return fmt.Sprintf("%d of %d tunnels never opened (%s)", n, total, errorWord(top))
		}
		return fmt.Sprintf("%d of %d tunnels never opened", n, total)
	}
	if rep.FailedOnlyOnErrorRate && top != "" {
		c := rep.Criteria
		return fmt.Sprintf("too many errors: %.2f%% (limit %.2f%%), mostly %s", c.ErrorRate*100, c.errorLimit()*100, errorWord(top))
	}
	if st := rep.Steady; rep.Criteria.ThroughputApplicable && rep.Rate == nil && st.ActualSeconds > 0 && st.AchievedRatio < passThreshold {
		return fmt.Sprintf("the proxy delivered only %.0f%% of the requested throughput", st.AchievedRatio*100)
	}
	if len(rep.Reasons) > 0 {
		r, _, _ := strings.Cut(rep.Reasons[0], " (") // drop the numeric detail; it is in the report
		return r
	}
	return "see the full report"
}

// briefStep is the step a stepped run's summary describes: the knee step,
// else the last measured step; nil for a run without steps.
func briefStep(rep *Report) *StepReport {
	var last *StepReport
	for i := range rep.Steps {
		s := &rep.Steps[i]
		if rep.Knee != nil && rep.Knee.Found && s.Step == rep.Knee.KneeStep {
			return s
		}
		if s.Result != stepNotRun {
			last = s
		}
	}
	return last
}

// runErrors are the whole run's error counts by kind.
func runErrors(rep *Report) map[string]int64 {
	m := map[string]int64{}
	add := func(x map[string]int64) {
		for k, v := range x {
			m[k] += v
		}
	}
	if rt := rep.Rate; rt != nil {
		add(rt.Startup.Errors)
		add(rt.Steady.Errors)
	} else {
		add(rep.Startup.Errors)
		add(rep.Steady.Errors)
	}
	return m
}

func topError(m map[string]int64) (string, int64) {
	var k string
	var n int64
	for a, v := range m {
		if v > n || v == n && a < k {
			k, n = a, v
		}
	}
	return k, n
}

// errorWords is the total, then the top k error kinds in words with counts.
func errorWords(m map[string]int64, k int) string {
	rest := map[string]int64{}
	for a, v := range m {
		rest[a] = v
	}
	var parts []string
	for len(parts) < k && len(rest) > 0 {
		a, v := topError(rest)
		delete(rest, a)
		parts = append(parts, fmt.Sprintf("%d× %s", v, errorWord(a)))
	}
	if len(rest) > 0 {
		parts = append(parts, "...")
	}
	if len(m) == 1 {
		return parts[0]
	}
	return fmt.Sprintf("%d: %s", sumErrors(m), strings.Join(parts, ", "))
}

// proxyRefusal returns "429 (connection limit)" for a proxy status refusal.
func proxyRefusal(cat string) (string, bool) {
	for _, p := range []string{"proxy_connect_status_", "proxy_auth_rejected_"} {
		if s, ok := strings.CutPrefix(cat, p); ok {
			return httpCodeWords(s), true
		}
	}
	return "", false
}

func httpCodeWords(code string) string {
	n, _ := strconv.Atoi(code)
	switch {
	case n == http.StatusTooManyRequests:
		return code + " (connection limit)"
	case n == http.StatusProxyAuthRequired:
		return code + " (credentials rejected)"
	case http.StatusText(n) != "":
		return code + " (" + strings.ToLower(http.StatusText(n)) + ")"
	}
	return code
}

var errorPhrases = map[string]string{
	"dial_timeout":                "timeout connecting to the proxy",
	"dial_refused":                "proxy port refused the connection",
	"dial_unreachable":            "proxy unreachable",
	"dial_error":                  "could not connect to the proxy",
	"dns_error":                   "DNS lookup failed",
	"local_fd_exhausted":          "out of file descriptors here",
	"local_ports_exhausted":       "out of local ports here",
	"proxy_connect_timeout":       "proxy did not answer CONNECT",
	"proxy_closed_during_connect": "proxy closed during CONNECT",
	"socks_auth_rejected":         "credentials rejected",
	"socks_connect_timeout":       "proxy did not answer CONNECT",
	"tls_handshake_timeout":       "TLS handshake timed out",
	"http_header_timeout":         "no response headers in time",
	"http_connection_reset":       "connection reset before the response",
	"http_closed_before_response": "closed before the response",
	"body_connection_reset":       "connection reset mid-download",
	"body_truncated":              "download cut short",
	"body_stall_timeout":          "download stalled",
	"hold_probe_timeout":          "keep-alive probe timed out",
	"hold_idle_closed":            "idle tunnel closed",
	"hold_idle_reset":             "idle tunnel reset",
	"generator_backlog":           "generator fell behind",
	"rate_unfinished":             "unfinished at the stop",
}

// errorWord is one error kind in plain words.
func errorWord(cat string) string {
	if code, ok := proxyRefusal(cat); ok {
		return "proxy refused with " + code
	}
	if s, ok := strings.CutPrefix(cat, "http_status_"); ok {
		return "file server answered " + httpCodeWords(s)
	}
	if s, ok := strings.CutPrefix(cat, "socks_reply_"); ok {
		return "proxy refused (SOCKS reply " + s + ")"
	}
	if p, ok := errorPhrases[cat]; ok {
		return p
	}
	return strings.ReplaceAll(cat, "_", " ")
}

// fmtSecs rounds milliseconds for reading: 0.38 s, 1.2 s, 12 s.
func fmtSecs(ms float64) string {
	s := ms / 1000
	switch {
	case s < 0.01:
		return "<0.01 s"
	case s < 1:
		return fmt.Sprintf("%.2f s", s)
	case s < 10:
		return fmt.Sprintf("%.1f s", s)
	}
	return fmt.Sprintf("%.0f s", s)
}

// num is a reading-friendly number: 3 significant digits, no exponent.
func num(x float64) string {
	if x >= 100 {
		return fmt.Sprintf("%.0f", x)
	}
	return strconv.FormatFloat(x, 'g', 3, 64)
}

func pct(a, b float64) float64 {
	if b <= 0 {
		return 0
	}
	return 100 * a / b
}
