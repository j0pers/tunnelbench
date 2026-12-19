package main

import (
	"io"
	"reflect"
	"testing"
	"time"
)

// --stop-at-knee evaluates the steps at every step boundary. r.mu, which
// every finishing tunnel needs, must not be held while percentiles are
// sorted: up to a million latency values per series and window. The result
// must equal the step reports built under the lock.
func TestKneeCheckSortsOutsideTheLock(t *testing.T) {
	for _, workload := range []string{workloadRate, workloadHold} {
		t.Run(workload, func(t *testing.T) {
			cfg, err := parseFlags([]string{"--workload", workload, "--steps", "2,4", "--step-ramp", "1s", "--step-duration", "2s"}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			r := newRunner(cfg, &Dialer{red: newRedactor("u", "p")}, io.Discard)
			r.t0 = time.Now()
			const n = 50_000
			last := -1
			for i, w := range r.sched {
				ws := &r.wins[i]
				ws.reached, ws.complete, ws.start, ws.end = true, true, r.t0.Add(time.Duration(i)*time.Second), r.t0.Add(time.Duration(i+1)*time.Second)
				m := &r.wm[i]
				m.attempts, m.requests, m.probes, m.errors = n, n, n, map[string]int64{"probe_timeout": 2}
				lat := time.Duration(i+1) * 10 * time.Millisecond // later steps are slower: the knee
				for k := range n {
					m.probeLat.add(lat + time.Duration(k%7)*time.Millisecond)
				}
				if r.rate != nil {
					st := &r.rate.stats[i]
					st.scheduled, st.started, st.completed = n, n, n
					for _, s := range []*samples{&st.tcp, &st.handshake, &st.tls, &st.ttfb, &st.total, &st.lag} {
						for k := range n {
							s.add(lat + time.Duration(k%7)*time.Millisecond)
						}
					}
				}
				if w.kind == windowMeasure {
					last = i
				}
			}
			var sorts, underLock int
			statsHook = func() {
				sorts++
				if r.mu.TryLock() {
					r.mu.Unlock()
				} else {
					underLock++
				}
			}
			defer func() { statsHook = func() {} }()
			now := r.t0.Add(time.Minute)
			_, got := r.kneeReachedAt(last, now)
			if sorts == 0 || underLock != 0 {
				t.Errorf("%d of %d percentile sorts ran while r.mu was held; want none", underLock, sorts)
			}
			statsHook = func() {}
			r.mu.Lock()
			want := r.stepReportsUpTo(r.snapshotSlotDowns(now.Add(24*time.Hour)), last, false)
			r.mu.Unlock()
			evaluateSteps(want, kneeThresholds(r.cfg))
			if !reflect.DeepEqual(got, want[len(want)-1]) {
				t.Errorf("step\n got %+v\nwant %+v", got, want[len(want)-1])
			}
		})
	}
}
