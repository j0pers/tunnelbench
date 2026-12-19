package main

import (
	"bytes"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A progress tick runs under r.mu, which every finishing tunnel needs to
// record its result. It must cost the same with 100 or 100k latency values
// in the windows: only counters are summed, no latency series is copied.
func TestRateProgressDoesNotCopyLatency(t *testing.T) {
	cfg, err := parseFlags([]string{"--workload", "rate", "--steps", "50,100", "--step-ramp", "1s", "--step-duration", "2s"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := newRunner(cfg, &Dialer{red: newRedactor("u", "p")}, &out)
	r.t0 = time.Now()
	const n = 100_000
	for i := range r.rate.stats {
		st := &r.rate.stats[i]
		st.scheduled, st.completed, st.failed, st.backlog = n, n-3, 3, 1
		for _, s := range []*samples{&st.tcp, &st.handshake, &st.tls, &st.ttfb, &st.total, &st.lag} {
			for range n {
				s.add(time.Millisecond)
			}
		}
	}
	iv := intervalSample{end: r.t0.Add(time.Second), win: 0}
	r.printRateProgress(iv)
	w := int64(len(r.rate.stats))
	if line, want := out.String(), fmt.Sprintf("scheduled %d, completed %d, failed %d (backlog %d)", w*n, w*(n-3), w*3, w); !strings.Contains(line, want) {
		t.Errorf("progress line: %q", line)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	const ticks = 10
	for range ticks {
		r.printRateProgress(iv)
	}
	runtime.ReadMemStats(&after)
	if perTick := (after.TotalAlloc - before.TotalAlloc) / ticks; perTick > 16<<10 {
		t.Errorf("one progress tick allocates %d bytes with %d latency values per series; want no copy of them", perTick, n)
	}
	if a := testing.AllocsPerRun(100, func() { sumRateCounts(r.rate.stats) }); a != 0 {
		t.Errorf("sumRateCounts allocates %.0f times per call, want 0", a)
	}
}
