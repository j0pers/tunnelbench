package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ErrorBaseline is the error rate of a --direct control run against the
// same file server (--baseline FILE). The proxy run may then have that
// much more: limit = --max-error-rate + ErrorRate, so errors the file
// server or the bench network cause on their own do not fail the proxy.
type ErrorBaseline struct {
	File      string  `json:"file"` // base name only
	RunID     string  `json:"run_id"`
	ErrorRate float64 `json:"error_rate"`
	Errors    int64   `json:"errors"`
	Units     int64   `json:"units"`
	Clients   int     `json:"virtual_customers"`
}

// errorLimit is the error rate a passing run may have: --max-error-rate,
// plus the baseline's error rate when there is one.
func errorLimit(maxRate float64, b *ErrorBaseline) float64 {
	return maxRate + baselineRate(b)
}

// jsonRate drops float noise from a sum shown in the JSON (0.005 + 0.025
// is 0.030000000000000002); verdicts compare the exact sum.
func jsonRate(x float64) float64 { return math.Round(x*1e12) / 1e12 }

// baselineRate is the baseline's error rate, 0 without a baseline.
func baselineRate(b *ErrorBaseline) float64 {
	if b == nil {
		return 0
	}
	return b.ErrorRate
}

// errorLimitText is the limit and, with a baseline, how it is made up.
func errorLimitText(maxRate float64, b *ErrorBaseline) string {
	if b != nil {
		return fmt.Sprintf("%.3f%% (--max-error-rate %.3f%% + direct baseline %.3f%%)", errorLimit(maxRate, b)*100, maxRate*100, b.ErrorRate*100)
	}
	return fmt.Sprintf("%.3f%%", maxRate*100)
}

func (c Config) errorLimit() float64         { return errorLimit(c.MaxErrorRate, c.baseline) }
func (c CriteriaReport) errorLimit() float64 { return errorLimit(c.MaxErrorRate, c.ErrorBaseline) }
func (c CriteriaReport) errorLimitText() string {
	return errorLimitText(c.MaxErrorRate, c.ErrorBaseline)
}

// loadBaseline reads a run report written by a --direct run and checks
// that its error rate is comparable with this run's: same workload (each
// counts errors over different units), same file URL, a single finished
// run. fileURL is this run's display URL (the form reports record).
func loadBaseline(path string, cfg Config, fileURL string) (*ErrorBaseline, error) {
	if cfg.Direct {
		return nil, errors.New("--baseline is for proxy runs; this run is itself --direct")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--baseline: %v", err)
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil || rep.Run.Mode == "" {
		return nil, fmt.Errorf("--baseline %s: not a tunnelbench run report (JSON)", path)
	}
	switch {
	case rep.Run.Mode != modeDirect:
		return nil, fmt.Errorf("--baseline %s is a %s run, not a --direct control run; run tunnelbench --direct against the same file server and pass its report", path, rep.Run.Mode)
	case rep.Steps != nil:
		return nil, fmt.Errorf("--baseline %s is a stepped run, which has one error rate per step; use a single --direct run", path)
	case rep.Status == statusIncomplete || rep.Status == statusInvalid:
		return nil, fmt.Errorf("--baseline %s has status %s; its error rate is not a usable baseline", path, rep.Status)
	case !rep.Criteria.ErrorRateEvaluated:
		return nil, fmt.Errorf("--baseline %s has no steady-state error rate", path)
	case rep.Workload.Kind != cfg.Workload:
		return nil, fmt.Errorf("--baseline %s is a %s run, this is a %s run; error rates of different workloads count different units", path, rep.Workload.Kind, cfg.Workload)
	}
	if a, b := normalURL(rep.Target.FileURL), normalURL(fileURL); a != b {
		return nil, fmt.Errorf("--baseline %s measured %s, this run uses %s; a baseline must use the same file URL", path, rep.Target.FileURL, fileURL)
	}
	return &ErrorBaseline{File: filepath.Base(path), RunID: rep.Run.ID, ErrorRate: rep.Criteria.ErrorRate,
		Errors: rep.Criteria.ErrorRateErrors, Units: rep.Criteria.ErrorRateUnits, Clients: rep.Workload.VirtualCustomers}, nil
}

// normalURL makes equal URLs compare equal: scheme and host in lower case,
// no default port, "/" for an empty path. Unparsable input stays as is.
func normalURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	u.Host = host
	if port != "" || strings.Contains(host, ":") {
		u.Host = net.JoinHostPort(host, port)
		u.Host = strings.TrimSuffix(u.Host, ":") // IPv6 without a port: [::1]
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	return u.String()
}
