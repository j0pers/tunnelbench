package main

import (
	"math/rand/v2"
	"testing"
	"time"
)

func fixedSampleRand(t *testing.T) {
	old := newSampleRand
	t.Cleanup(func() { newSampleRand = old })
	newSampleRand = func() *rand.Rand { return rand.New(rand.NewPCG(1, 2)) }
}

// Past the cap the kept values are a uniform sample of the whole window,
// so a slowdown late in the run shows in the percentiles.
func TestSamplesCoverTheWholeWindow(t *testing.T) {
	fixedSampleRand(t)
	const n = 2_400_000 // --rate 2000 for 20 minutes
	fast, slow := 10*time.Millisecond, 100*time.Millisecond
	for _, tc := range []struct {
		name     string
		slowFrom int // values from this index on are 10x slower
		p50, p99 float64
	}{
		{"last 60% slower", n * 4 / 10, 100, 100},
		{"last 2% slower", n * 98 / 100, 10, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s samples
			for i := range n {
				d := fast
				if i >= tc.slowFrom {
					d = slow
				}
				s.add(d)
			}
			st := s.stats()
			if st.P50 != tc.p50 || st.P99 != tc.p99 {
				t.Errorf("p50 %.0f ms, p99 %.0f ms; want %.0f and %.0f (the slow tail is %.0f%% of the run)",
					st.P50, st.P99, tc.p50, tc.p99, 100*float64(n-tc.slowFrom)/n)
			}
			if len(s.vals) != maxLatencySamples || st.N != maxLatencySamples || st.SampledFrom != n || st.Max != 100 {
				t.Errorf("kept %d, N %d, sampled from %d, max %v", len(s.vals), st.N, st.SampledFrom, st.Max)
			}
		})
	}
}

// Under the cap nothing changes: every value is kept in order, no random
// numbers are drawn, and the stats equal those of the plain values.
func TestSamplesUnderTheCapAreExact(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	var s samples
	var plain []time.Duration
	for range 5000 {
		d := time.Duration(rng.Int64N(int64(time.Second)))
		s.add(d)
		plain = append(plain, d)
	}
	if s.rng != nil || s.sampled() || len(s.vals) != len(plain) {
		t.Fatalf("sampled under the cap: rng %v, kept %d of %d", s.rng != nil, len(s.vals), s.seen)
	}
	for i := range plain {
		if s.vals[i] != plain[i] {
			t.Fatalf("value %d changed", i)
		}
	}
	if got, want := s.stats(), latencyStats(plain); got != want {
		t.Errorf("stats %+v, want %+v", got, want)
	}
	// Merging unsampled series is plain concatenation, as before.
	m := mergeSamples(s, s)
	if len(m.vals) != 2*len(plain) || m.seen != int64(2*len(plain)) || m.sampled() || m.vals[len(plain)] != plain[0] {
		t.Errorf("merge of unsampled series: kept %d of %d", len(m.vals), m.seen)
	}
}

// A merge with a sampled series stays a uniform sample of all the values.
func TestMergeSampledSeries(t *testing.T) {
	fixedSampleRand(t)
	var big, small samples
	for range 3 * maxLatencySamples {
		big.add(100 * time.Millisecond)
	}
	for range 300_000 {
		small.add(10 * time.Millisecond)
	}
	m := mergeSamples(small, big) // 300k fast of 3.3M: about 9.1% fast
	fastKept := 0
	for _, d := range m.vals {
		if d == 10*time.Millisecond {
			fastKept++
		}
	}
	if share := float64(fastKept) / float64(len(m.vals)); share < 0.085 || share > 0.097 || m.seen != 3_300_000 {
		t.Errorf("fast share %.3f of %d kept (seen %d), want about 0.091", share, len(m.vals), m.seen)
	}
}

// Merged rate windows (the startup window spans several steps) keep the
// latency of every step.
func TestMergeRateStatsKeepsLatency(t *testing.T) {
	var a, b rateStats
	a.total.add(10 * time.Millisecond)
	b.total.add(30 * time.Millisecond)
	b.lag.add(time.Millisecond)
	m := mergeRateStats(a, b)
	if m.total.seen != 2 || len(m.total.vals) != 2 || m.lag.seen != 1 || m.total.stats().Max != 30 {
		t.Errorf("merged total %+v, lag %+v", m.total, m.lag)
	}
}

// Every part of a merge is represented in proportion to how many values it
// saw, however small: averaged over many merges, a part keeps seen x ratio
// values, so a startup phase with one value is not always dropped.
func TestMergeKeepsEveryPartInProportion(t *testing.T) {
	seed := uint64(0)
	old := newSampleRand
	t.Cleanup(func() { newSampleRand = old })
	newSampleRand = func() *rand.Rand { seed++; return rand.New(rand.NewPCG(seed, 7)) }

	var startup, short samples
	startup.add(time.Second) // one value
	for range 30 {
		short.add(time.Millisecond)
	}
	steady := samples{vals: make([]time.Duration, 1000), seen: 20_000} // a 1-in-20 sample
	for i := range steady.vals {
		steady.vals[i] = 10 * time.Millisecond
	}
	const merges = 4000
	var startupKept, shortKept, total int
	for range merges {
		m := mergeSamples(startup, short, steady)
		for _, d := range m.vals {
			switch d {
			case time.Second:
				startupKept++
			case time.Millisecond:
				shortKept++
			}
		}
		total += len(m.vals)
		if m.seen != 20_031 || m.max != time.Second {
			t.Fatalf("seen %d max %v", m.seen, m.max)
		}
	}
	// ratio 1000/20000 = 0.05: startup 0.05 per merge, short 1.5, all 1001.55.
	if got := float64(startupKept) / merges; got < 0.04 || got > 0.06 {
		t.Errorf("startup kept %.3f values per merge, want 0.05", got)
	}
	if got := float64(shortKept) / merges; got < 1.45 || got > 1.55 {
		t.Errorf("short part kept %.3f values per merge, want 1.5", got)
	}
	if got := float64(total) / merges; got < 1001.4 || got > 1001.7 {
		t.Errorf("merged %.2f values per merge, want 1001.55", got)
	}
}
