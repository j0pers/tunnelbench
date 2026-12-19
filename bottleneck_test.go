package main

import (
	"strings"
	"testing"
)

// Every possible-bottleneck rule, each fed a before/after pair that must
// trigger it (exact hint text) and one just below its threshold that must not.
func TestBottleneckRules(t *testing.T) {
	sysctl := func(name, v string) SysctlReading { return SysctlReading{Name: name, Value: v, Status: readOK} }
	grew := func(w *server, scope, name string, delta int64) {
		w.Diff.Counters = append(w.Diff.Counters, CounterDelta{Scope: scope, Name: name, Before: 10, After: 10 + delta, Delta: delta})
	}
	// pick returns a when the pair must trigger the rule, b when it is just below.
	pick := func(trigger bool, a, b int64) int64 {
		if trigger {
			return a
		}
		return b
	}
	rows := []struct {
		rule string
		hint string
		set  func(c *combined, w *server, trigger bool)
	}{
		{"generator_invalid", "results describe the test bench, not the proxy: the generator self-check was SUSPECT: generator CPU 97% busy",
			func(c *combined, w *server, trigger bool) {
				c.Run.Status, c.Run.GenHealth.Reasons = statusFail, []string{"generator CPU 97% busy"}
				if trigger {
					c.Run.Status = statusInvalid
				}
			}},
		{"tcp_memory", "possible: stalls likely caused by TCP memory pressure on w1 (worker): the generator saw 12 body stalls or truncations; TCPRcvQDrop +100 in netns proxyd (pid 1234)",
			func(c *combined, w *server, trigger bool) {
				c.Run.Steady.Errors["body_stall_timeout"] = 12
				grew(w, "netns proxyd (pid 1234)", "TcpExt.TCPRcvQDrop", pick(trigger, 100, 0))
			}},
		// 81% and 79% of a 1000 Mbit/s link over 10 s: bytes*8/s.
		{"link_saturation", "possible: link of w1 (worker) near saturation: eth0 tx averaged 810 Mbit/s of 1000 Mbit/s (81%) while the generator saw 3 connect timeouts or 504s",
			func(c *combined, w *server, trigger bool) {
				c.Run.Steady.Errors["proxy_connect_timeout"] = 3
				w.Static.Interfaces = []StaticInterface{{Name: "eth0", SpeedMbps: Reading{"1000", readOK}}}
				grew(w, "interface eth0", "tx_bytes", pick(trigger, 1_012_500_000, 987_500_000))
				grew(w, "interface eth0", "rx_bytes", 1_000_000)
			}},
		{"restart", "possible: a process on w1 (worker) was killed or restarted during the test: proxyd restarted (pid 5678 -> 6000)",
			func(c *combined, w *server, trigger bool) {
				w.Diff.Processes = []ProcessMatch{{"proxyd", 5678, 5678, "same"}}
				if trigger {
					w.Diff.Processes = []ProcessMatch{{"proxyd", 5678, 6000, "restarted"}}
				}
			}},
		{"oom", "possible: a process on w1 (worker) was killed or restarted during the test: oom_kill +1 in proxyd cgroup",
			func(c *combined, w *server, trigger bool) { grew(w, "proxyd cgroup", "oom_kill", pick(trigger, 1, 0)) }},
		{"accept_queue", "possible: accept queue overflow on w1 (worker): ListenOverflows +5 in host",
			func(c *combined, w *server, trigger bool) {
				grew(w, "host", "TcpExt.ListenOverflows", pick(trigger, 5, 0))
			}},
		{"conntrack_full", "possible: connection-tracking table nearly full on w1 (worker): 900 of 1000 entries (90%)",
			func(c *combined, w *server, trigger bool) {
				w.Static.Sysctls = []SysctlReading{sysctl("net.netfilter.nf_conntrack_max", "1000")}
				w.After.Conntrack = DynCount{readOK, pick(trigger, 900, 899)}
			}},
		{"open_files", "possible: proxyd (pid 1234) on w1 (worker) near the open-files limit: 900 of 1000 open (90%)",
			func(c *combined, w *server, trigger bool) {
				w.Static.Processes = []StaticProcess{{Name: "proxyd", PID: 1234, OpenFilesSoft: Reading{"1000", readOK}}}
				w.After.Processes = []DynProcess{{Name: "proxyd", PID: 1234, OpenFDs: DynCount{readOK, pick(trigger, 900, 899)}}}
			}},
		{"configured_limit: host ports", "possible: near a configured limit on w1 (worker): 900 tunnels at the peak vs ip_local_port_range ports 1000 (90%)",
			func(c *combined, w *server, trigger bool) {
				w.Static.Sysctls = []SysctlReading{sysctl("net.ipv4.ip_local_port_range", "1000\t1999")}
				c.Run.Workload.TotalTunnels = int(pick(trigger, 900, 899))
			}},
		{"configured_limit: host ports minus reserved, rate run", "possible: near a configured limit on w1 (worker): 810 tunnels at the peak vs ip_local_port_range ports (minus 100 reserved) 900 (90%)",
			func(c *combined, w *server, trigger bool) {
				w.Static.Sysctls = []SysctlReading{sysctl("net.ipv4.ip_local_port_range", "1000\t1999"), sysctl("net.ipv4.ip_local_reserved_ports", "80,1000-1099")}
				c.Run.Rate = &RateReport{}
				c.Run.Rate.Steady.InflightMax = pick(trigger, 810, 809)
			}},
		// Every port of the range reserved: any tunnel at all is past the limit.
		{"configured_limit: no free ports", "possible: no free local ports on w1 (worker): all of ip_local_port_range 40000-40999 is reserved; 1 tunnels at the peak",
			func(c *combined, w *server, trigger bool) {
				w.Static.Sysctls = []SysctlReading{sysctl("net.ipv4.ip_local_port_range", "40000\t40999"), sysctl("net.ipv4.ip_local_reserved_ports", "40000-40999")}
				c.Run.Workload.TotalTunnels = int(pick(trigger, 1, 0))
			}},
		// The worker's own network namespace (Docker) has its own range; the host's is far away.
		{"configured_limit: netns ports", "possible: near a configured limit on w1 (worker): 891 tunnels at the peak vs ip_local_port_range ports (minus 10 reserved) in the network namespace of proxyd (pid 1234) 990 (90%)",
			func(c *combined, w *server, trigger bool) {
				w.Static.Sysctls = []SysctlReading{sysctl("net.ipv4.ip_local_port_range", "32768\t60999")}
				w.Static.Processes = []StaticProcess{{Name: "proxyd", PID: 1234, NetNS: Reading{"own", readOK}, NetNSSysctls: []SysctlReading{
					sysctl("net.ipv4.ip_local_port_range", "40000\t40999"), sysctl("net.ipv4.ip_local_reserved_ports", "40000-40009")}}}
				c.Run.Steady.LiveTunnelsMax = int(pick(trigger, 891, 890))
			}},
		{"configured_limit: PROXY_MAX_GLOBAL_CONNS", "possible: near a configured limit on w1 (worker): 900 tunnels at the peak vs proxyd (pid 1234) PROXY_MAX_GLOBAL_CONNS 1000 (90%)",
			func(c *combined, w *server, trigger bool) {
				w.Static.Processes = []StaticProcess{{Name: "proxyd", PID: 1234, AppLimits: []EnvVar{{"PROXY_MAX_GLOBAL_CONNS", "1000"}}}}
				c.Run.Workload.TotalTunnels = int(pick(trigger, 900, 899))
			}},
	}
	ruleIDs := map[string]bool{}
	for _, r := range bottleneckRules {
		ruleIDs[r.ID] = false
	}
	for _, row := range rows {
		for _, trigger := range []bool{true, false} {
			rep := &Report{Status: statusPass}
			rep.Steady.Errors = map[string]int64{}
			w := &server{Role: "worker", Host: "w1", Static: &StaticSnapshot{}, After: &DynamicSnapshot{}, Diff: &DiffReport{Seconds: 10}}
			c := &combined{Run: rep, Servers: []*server{w}}
			row.set(c, w, trigger)
			c.evaluate()
			got := strings.Join(c.Bottlenecks, "\n")
			switch {
			case trigger && got != row.hint:
				t.Errorf("%s must trigger:\n got %q\nwant %q", row.rule, got, row.hint)
			case !trigger && got != "":
				t.Errorf("%s just below its threshold must not trigger, got %q", row.rule, got)
			}
		}
		id, _, _ := strings.Cut(row.rule, ":")
		if id == "restart" || id == "oom" {
			id = "restart_or_oom"
		}
		if _, ok := ruleIDs[id]; !ok {
			t.Errorf("row %q names no rule", row.rule)
		}
		ruleIDs[id] = true
	}
	for id, covered := range ruleIDs {
		if !covered {
			t.Errorf("rule %s has no row", id)
		}
	}
}
