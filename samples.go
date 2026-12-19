package main

import (
	"math/rand/v2"
	"slices"
	"time"
)

// samples is one latency series. Every value counts in seen and max; vals
// keeps all of them up to maxLatencySamples and, beyond that, a uniform
// random sample of that size (reservoir sampling, Algorithm R). Memory
// stays bounded and the percentiles still cover the whole window, not
// just its beginning. The caller serializes add (every series is guarded
// by the mutex of its owner).
type samples struct {
	vals []time.Duration
	seen int64
	max  time.Duration
	rng  *rand.Rand // created when the series first exceeds the cap
}

// newSampleRand seeds each sampled series; tests replace it with a fixed seed.
var newSampleRand = func() *rand.Rand { return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())) }

func (s *samples) add(d time.Duration) {
	s.seen++
	s.max = max(s.max, d)
	if len(s.vals) < maxLatencySamples {
		s.vals = append(s.vals, d)
		return
	}
	if s.rng == nil {
		s.rng = newSampleRand()
	}
	if j := s.rng.Int64N(s.seen); j < int64(len(s.vals)) {
		s.vals[j] = d
	}
}

// statsHook runs before every percentile computation (a sort); tests use it
// to check that no sort runs while r.mu is held.
var statsHook = func() {}

// clone is a copy that shares no memory with s (read-only: no rng).
func (s samples) clone() samples {
	s.vals, s.rng = slices.Clone(s.vals), nil
	return s
}

// sampled reports whether vals is a sample rather than every value.
func (s samples) sampled() bool { return s.seen > int64(len(s.vals)) }

// stats are the percentiles of vals; Max is the exact maximum of every
// value, and SampledFrom says how many values vals was sampled from.
func (s samples) stats() LatencyStats {
	statsHook()
	st := latencyStats(s.vals)
	if len(s.vals) > 0 {
		st.Max = round3(float64(s.max) / float64(time.Millisecond))
	}
	if s.sampled() {
		st.SampledFrom = s.seen
	}
	return st
}

// mergeSamples combines series. Unsampled series are concatenated as they
// are. If any is sampled, each one contributes a random subset of about
// seen x the lowest kept/seen ratio among them, so the result is again a
// uniform sample of all the values. The fraction is rounded up with its
// own probability: always rounding down would drop a one-value startup
// phase from every merge and keep up to one value too few of every part.
func mergeSamples(parts ...samples) samples {
	var m samples
	ratio := 1.0
	for _, p := range parts {
		m.seen += p.seen
		m.max = max(m.max, p.max)
		if p.seen > 0 {
			ratio = min(ratio, float64(len(p.vals))/float64(p.seen))
		}
	}
	var rng *rand.Rand
	for _, p := range parts {
		k := len(p.vals)
		if ratio < 1 {
			if rng == nil {
				rng = newSampleRand()
			}
			q := float64(p.seen) * ratio
			k = int(q)
			if rng.Float64() < q-float64(k) {
				k++
			}
			k = min(k, len(p.vals))
		}
		if k == len(p.vals) {
			m.vals = append(m.vals, p.vals...)
			continue
		}
		v := append([]time.Duration(nil), p.vals...)
		for i := 0; i < k; i++ { // partial Fisher-Yates: v[:k] is a uniform subset
			j := i + rng.IntN(len(v)-i)
			v[i], v[j] = v[j], v[i]
		}
		m.vals = append(m.vals, v[:k]...)
	}
	return m
}
