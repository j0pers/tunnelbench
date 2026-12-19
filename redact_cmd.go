package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// tunnelbench redact: shareable copies of the tool's reports with
// infrastructure details removed. For FILE.ext it writes FILE.public.ext and
// never touches the original. Placeholders are deterministic within one
// invocation: the same original maps to the same placeholder in every file
// given together.

const (
	catHost      = "hostname"
	catProxy     = "proxy host"
	catURLHost   = "URL host"
	catDomain    = "domain name"
	catIPv4      = "IPv4"
	catIPv6      = "IPv6"
	catLabel     = "label value"
	catPath      = "file path"
	catContainer = "container ID"
	catDigest    = "image digest"

	labelRedacted  = "<redacted>"
	digestRedacted = "sha256:<redacted>"
	// The safety check looks for originals of at least this length anywhere
	// (substring); shorter ones only as whole tokens.
	leakSubstringMin = 6
)

var (
	// A bracketed IPv6 host ([2001:db8::5]:8080) is part of the URL; a "]"
	// anywhere else ends it (Markdown link text).
	reURL  = regexp.MustCompile(`https?://(?:\[[0-9A-Za-z:.%_~-]+\][^\s|)"'<>\]]*|[^\s|)"'<>\]]+)`)
	reIPv4 = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\b`)
	// IPv6 with an optional dotted IPv4 tail (::ffff:10.1.2.3, 64:ff9b::10.1.2.3),
	// so the address is matched whole and never split into two halves.
	reIPv6   = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:(?:\.[0-9]{1,3}){3})?`)
	reDigest = regexp.MustCompile(`sha256:[0-9a-fA-F]{6,64}`)
	// Host names with a dot and a common top-level domain (sysctl names such
	// as net.ipv4.tcp_mem do not end in one). ".example" placeholders are
	// not matched.
	reDomain = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|de|nl|ru|pl|eu|uk|fr|info|biz|cloud|dev|app|xyz|local|internal|lan|corp|host|server)\b`)
	// Container IDs in cgroup paths: docker-<id>.scope, cri-containerd-<id>,
	// or a 12-64 character hex segment.
	reContainer = regexp.MustCompile(`(?:docker|cri-containerd|crio|libpod)-([0-9A-Za-z]+)|\b([0-9a-f]{12,64})\b`)
	// The names inspect gives its files: inspect-<kind>-<role>-<host>-<UTC>.
	// Inside a name the host is not a whole token ("-" joins it to the rest).
	// A host in a name uses only inspect's file-name characters and may itself
	// contain "<timestamp>.json"; the name ends where another character follows.
	reInspectName = regexp.MustCompile(`inspect-(static|dynamic|diff)-(generator|worker|exit|other)-([A-Za-z0-9._-]+?)-(\d{8}T\d{6}Z\.(?:public\.)?(?:json|md))([^A-Za-z0-9._-]|$)`)
)

// Param names whose value is redacted by rule (run metadata parameters).
var paramRules = map[string]string{"proxy_host": catProxy, "file_url": "url", "exit-ip-url": "url", "results-dir": catPath, "ca-file": catPath, "baseline": catPath}

type redactMapping struct {
	Category    string `json:"category"`
	Original    string `json:"original"`
	Placeholder string `json:"placeholder"`
}

type redactor2 struct {
	keep     map[string]bool
	byOrig   map[string]*redactMapping
	order    []*redactMapping
	counters map[string]int
	phase    int // 1 collect, 2 rewrite
}

func newRedactState(keep []string) *redactor2 {
	r := &redactor2{keep: map[string]bool{}, byOrig: map[string]*redactMapping{}, counters: map[string]int{}}
	for _, k := range keep {
		r.keep[k] = true
	}
	return r
}

func (r *redactor2) note(cat, orig string) {
	if orig == "" || r.phase != 1 {
		return
	}
	if m, ok := r.byOrig[orig]; ok {
		// A more precise category wins; a host is a host even if it was seen
		// as a label value first (its placeholder goes into file names).
		if (m.Category == catDomain && cat != catDomain) || (m.Category == catLabel && cat == catHost) {
			m.Category = cat
		}
		return
	}
	m := &redactMapping{Category: cat, Original: orig}
	r.byOrig[orig] = m
	r.order = append(r.order, m)
}

// allocate gives every original a placeholder, skipping any placeholder
// that is itself an original value.
func (r *redactor2) allocate() {
	next := func(cat string, gen func(n int) string) string {
		for {
			r.counters[cat]++
			p := gen(r.counters[cat])
			if _, clash := r.byOrig[p]; !clash {
				return p
			}
		}
	}
	for _, m := range r.order {
		switch m.Category {
		case catHost:
			m.Placeholder = next(catHost, func(n int) string { return fmt.Sprintf("host-%d", n) })
		case catProxy:
			m.Placeholder = next(catProxy, func(n int) string { return fmt.Sprintf("proxy-%d.example", n) })
		case catURLHost:
			m.Placeholder = next(catURLHost, func(n int) string { return fmt.Sprintf("files-%d.example", n) })
		case catDomain:
			m.Placeholder = next(catDomain, func(n int) string { return fmt.Sprintf("name-%d.example", n) })
		case catIPv4:
			m.Placeholder = next(catIPv4, func(n int) string {
				nets := []string{"192.0.2.", "198.51.100.", "203.0.113."}
				return nets[(n-1)/254%3] + strconv.Itoa((n-1)%254+1)
			})
		case catIPv6:
			m.Placeholder = next(catIPv6, func(n int) string { return fmt.Sprintf("2001:db8::%x", n) })
		case catLabel:
			m.Placeholder = labelRedacted
		case catPath:
			m.Placeholder = pathBase(m.Original)
		case catContainer:
			m.Placeholder = next(catContainer, func(n int) string { return fmt.Sprintf("ctr-%d", n) })
		case catDigest:
			m.Placeholder = digestRedacted
		}
	}
}

// ipKey reads an address in any textual form (upper case, uncompressed,
// IPv4-mapped in hex or dotted) as one canonical original: IPv4-mapped
// addresses are their IPv4 address, zones are dropped. ok is false for text
// that is not an address.
func ipKey(s string) (key, cat string, ok bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", "", false
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String(), catIPv4, true
	}
	return a.String(), catIPv6, true
}

// ipOriginal is the mapping of an address in any form, if it was collected
// under any category (an address may first be seen as the proxy host).
func (r *redactor2) ipOriginal(s string) *redactMapping {
	if key, _, ok := ipKey(s); ok {
		return r.byOrig[key]
	}
	return nil
}

// pathBase is the last element of a Unix or Windows path, on any platform
// (a report may come from another operating system).
func pathBase(s string) string {
	t := strings.TrimRight(s, `/\`)
	if i := strings.LastIndexAny(t, `/\`); i >= 0 {
		t = t[i+1:]
	}
	if t == "" {
		return s // "/" alone
	}
	return t
}

func (r *redactor2) ph(orig string) string {
	if m, ok := r.byOrig[orig]; ok {
		return m.Placeholder
	}
	return orig
}

// ---- order-preserving JSON ----

type jobj struct {
	keys []string
	m    map[string]any
}

func decodeOrdered(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			o := &jobj{m: map[string]any{}}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, _ := kt.(string)
				val, err := decodeOrdered(dec)
				if err != nil {
					return nil, err
				}
				if _, dup := o.m[k]; !dup {
					o.keys = append(o.keys, k)
				}
				o.m[k] = val
			}
			_, err := dec.Token() // }
			return o, err
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := decodeOrdered(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			_, err := dec.Token() // ]
			return arr, err
		}
	}
	return t, nil // string, json.Number, bool or nil
}

func encodeOrdered(b *bytes.Buffer, v any, indent string) {
	switch x := v.(type) {
	case *jobj:
		if len(x.keys) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{\n")
		for i, k := range x.keys {
			kb, _ := json.Marshal(k)
			b.WriteString(indent + "  ")
			b.Write(kb)
			b.WriteString(": ")
			encodeOrdered(b, x.m[k], indent+"  ")
			if i < len(x.keys)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(indent + "}")
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[\n")
		for i, e := range x {
			b.WriteString(indent + "  ")
			encodeOrdered(b, e, indent+"  ")
			if i < len(x)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(indent + "]")
	case json.Number:
		b.WriteString(x.String())
	default:
		vb, _ := json.Marshal(x)
		b.Write(vb)
	}
}

// ---- rules on structured fields ----

func (r *redactor2) str(v any, cat string) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	switch cat {
	case "url":
		return r.urlRewrite(s)
	case catPath:
		if pathBase(s) == s {
			return s // no directory to remove
		}
	default:
		if key, _, ok := ipKey(s); ok {
			s = key // one original for every form of an address
		}
	}
	r.note(cat, s)
	if r.phase == 2 {
		return r.ph(s)
	}
	return s
}

// walk applies the structured rules, then the text rules to every string.
func (r *redactor2) walk(v any, key string) any {
	switch x := v.(type) {
	case *jobj:
		if name, ok := x.m["name"].(string); ok {
			if cat, ok := paramRules[name]; ok {
				if _, has := x.m["value"]; has {
					x.m["value"] = r.str(x.m["value"], cat)
				}
			}
		}
		for _, k := range x.keys {
			val := x.m[k]
			switch k {
			case "hostname":
				if o, ok := val.(*jobj); ok { // a Reading {value, status}
					o.m["value"] = r.str(o.m["value"], catHost)
				} else {
					val = r.str(val, catHost)
				}
			case "proxy_host":
				val = r.str(val, catProxy)
			case "root":
				val = r.str(val, catPath)
			case "labels":
				if o, ok := val.(*jobj); ok {
					for _, lk := range o.keys {
						if !r.keep[lk] {
							o.m[lk] = r.str(o.m[lk], catLabel)
						}
					}
				}
			case "cgroup":
				if o, ok := val.(*jobj); ok {
					o.m["value"] = r.cgroup(o.m["value"])
				} else {
					val = r.cgroup(val)
				}
			}
			x.m[k] = r.walk(val, k)
		}
		return x
	case []any:
		for i := range x {
			x[i] = r.walk(x[i], key)
		}
		return x
	case string:
		return r.text(x)
	}
	return v
}

func (r *redactor2) cgroup(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	for _, m := range reContainer.FindAllStringSubmatch(s, -1) {
		id := m[1]
		if id == "" {
			id = m[2]
		}
		r.note(catContainer, id)
	}
	return v // replaced by the text pass (exact originals)
}

func (r *redactor2) urlRewrite(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		i := strings.Index(s, "://")
		if i < 0 {
			return s // not a URL (an unset parameter)
		}
		// Its host, user info and query are unknown: keep none of it.
		return s[:i+3] + "URL-REDACTED"
	}
	host := u.Hostname()
	cat := catURLHost
	if key, c, ok := ipKey(host); ok {
		host, cat = key, c
	}
	r.note(cat, host)
	if r.phase == 1 {
		return s
	}
	h := r.ph(host)
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if p := u.Port(); p != "" {
		h += ":" + p
	}
	return u.Scheme + "://" + h + u.EscapedPath() // query and fragment removed
}

// inspectNames collects (phase 1) or replaces (phase 2) the host inside
// inspect file names.
func (r *redactor2) inspectNames(s string) string {
	return reInspectName.ReplaceAllStringFunc(s, func(name string) string {
		m := reInspectName.FindStringSubmatch(name)
		if r.phase == 1 {
			r.note(catHost, m[3])
			return name
		}
		return "inspect-" + m[1] + "-" + m[2] + "-" + r.ph(m[3]) + "-" + m[4] + m[5]
	})
}

// text scans (phase 1) or rewrites (phase 2) free text.
func (r *redactor2) text(s string) string {
	s = r.inspectNames(s)
	if r.phase == 1 {
		for _, u := range reURL.FindAllString(s, -1) {
			r.urlRewrite(strings.TrimRight(u, ".,;:"))
		}
		for _, d := range reDigest.FindAllString(s, -1) {
			r.note(catDigest, d)
		}
		for _, ip := range reIPv4.FindAllString(s, -1) {
			r.note(catIPv4, ip)
		}
		for _, c := range reIPv6.FindAllString(s, -1) {
			// Noted in canonical form; an IPv4-mapped address is its IPv4
			// address. "::" (as in the cgroup line 0::/x) is no address to hide.
			if key, cat, ok := ipKey(c); ok && key != "::" {
				r.note(cat, key)
			}
		}
		for _, d := range reDomain.FindAllString(s, -1) {
			r.note(catDomain, d)
		}
		return s
	}
	s = reURL.ReplaceAllStringFunc(s, func(u string) string {
		trail := u[len(strings.TrimRight(u, ".,;:")):]
		return r.urlRewrite(strings.TrimRight(u, ".,;:")) + trail
	})
	s = reDigest.ReplaceAllString(s, digestRedacted)
	// Container IDs inside cgroup patterns (docker-<id>.scope, a hex segment):
	// only IDs collected from cgroup fields are replaced.
	s = reContainer.ReplaceAllStringFunc(s, func(m string) string {
		sub := reContainer.FindStringSubmatch(m)
		if sub[1] != "" {
			if mp, ok := r.byOrig[sub[1]]; ok && mp.Category == catContainer {
				return strings.TrimSuffix(m, sub[1]) + mp.Placeholder
			}
			return m
		}
		if mp, ok := r.byOrig[sub[2]]; ok && mp.Category == catContainer {
			return mp.Placeholder
		}
		return m
	})
	// Addresses in any textual form; an IPv4-mapped one keeps its ::ffff:
	// prefix and gets the IPv4 placeholder.
	s = reIPv6.ReplaceAllStringFunc(s, func(c string) string {
		m := r.ipOriginal(c)
		switch {
		case m == nil:
			return c
		case m.Category == catIPv4:
			return "::ffff:" + m.Placeholder
		}
		return m.Placeholder
	})
	// Exact originals, longest first, as whole tokens.
	origs := make([]*redactMapping, 0, len(r.order))
	for _, m := range r.order {
		if m.Category != catDigest {
			origs = append(origs, m)
		}
	}
	sort.SliceStable(origs, func(i, j int) bool { return len(origs[i].Original) > len(origs[j].Original) })
	for _, m := range origs {
		if m.Category == catLabel && (len(m.Original) < 3 || isNumeric(m.Original)) {
			continue // too short to replace as free text; "key=value" forms are handled below
		}
		s = replaceToken(s, m.Original, m.Placeholder)
	}
	return s
}

func isNumeric(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// replaceToken replaces orig where it is not part of a longer token.
func replaceToken(s, orig, repl string) string {
	if orig == "" || !strings.Contains(s, orig) {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, orig)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := i + len(orig)
		before := i == 0 || !isTokenChar(s[i-1]) || !isTokenChar(orig[0])
		after := j == len(s) || !isTokenChar(s[j]) || !isTokenChar(orig[len(orig)-1])
		if before && after {
			b.WriteString(s[:i] + repl)
		} else {
			b.WriteString(s[:j])
		}
		s = s[j:]
	}
}

// labelPairs replaces "key=value" label forms in text (Markdown and text
// reports write labels like that), for non-kept keys.
func (r *redactor2) labelPairs(s string, labels map[string]string) string {
	for k, v := range labels {
		if !r.keep[k] && v != "" {
			repl := labelRedacted
			if m, ok := r.byOrig[v]; ok && m.Placeholder != "" {
				repl = m.Placeholder // a host label: the same placeholder as in JSON
			}
			s = strings.ReplaceAll(s, k+"="+v, k+"="+repl)
		}
	}
	return s
}

// ---- files ----

type redactInput struct {
	path   string
	isJSON bool
	tree   any
	text   string
	out    string
}

func publicName(p string) string {
	ext := filepath.Ext(p)
	return strings.TrimSuffix(p, ext) + ".public" + ext
}

// collectLabels gathers label key/value pairs from every JSON tree (before
// rewriting), for the "key=value" text pass.
func collectLabels(v any, into map[string]string) {
	switch x := v.(type) {
	case *jobj:
		for _, k := range x.keys {
			if k == "labels" {
				if o, ok := x.m[k].(*jobj); ok {
					for _, lk := range o.keys {
						if s, ok := o.m[lk].(string); ok {
							into[lk] = s
						}
					}
				}
			}
			collectLabels(x.m[k], into)
		}
	case []any:
		for _, e := range x {
			collectLabels(e, into)
		}
	}
}

// removeFile deletes a leaking public copy and readPublic reads one back
// for the leak check; tests make them fail.
var (
	removeFile = os.Remove
	readPublic = os.ReadFile
)

// leak is a public copy that still contains an original value of category.
type leak struct{ path, category string }

// jsonEscaped is s as it appears inside a JSON string written by
// encoding/json (which also escapes <, > and &).
func jsonEscaped(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// checkLeaks scans each output for every original (JSON-escaped too in a
// JSON copy), and for every textual form of an original address; it returns the files that still contain one
// (never the value).
func checkLeaks(outputs []string, origs []*redactMapping) ([]leak, error) {
	var leaked []leak
	addrs := map[string]string{} // canonical address -> category
	for _, m := range origs {
		if key, cat, ok := ipKey(m.Original); ok && m.Original != m.Placeholder {
			addrs[key] = cat
		}
	}
	for _, p := range outputs {
		b, err := readPublic(p)
		if err != nil {
			return nil, err
		}
		s := string(b)
		isJSON := strings.EqualFold(filepath.Ext(p), ".json")
		for _, m := range origs {
			o := m.Original
			if o == m.Placeholder || (m.Category == catLabel && (len(o) < 3 || isNumeric(o))) {
				continue
			}
			forms := []string{o}
			if e := jsonEscaped(o); isJSON && e != o {
				forms = append(forms, e) // a JSON copy holds "\" and quotes escaped
			}
			found := false
			for _, f := range forms {
				if len(o) >= leakSubstringMin {
					found = found || strings.Contains(s, f)
				} else {
					found = found || replaceToken(s, f, "\x00") != s
				}
			}
			if found {
				leaked = append(leaked, leak{p, m.Category})
				break
			}
		}
		if len(leaked) > 0 && leaked[len(leaked)-1].path == p {
			continue
		}
		for _, c := range append(reIPv6.FindAllString(s, -1), reIPv4.FindAllString(s, -1)...) {
			if key, _, ok := ipKey(c); ok && addrs[key] != "" {
				leaked = append(leaked, leak{p, addrs[key]})
				break
			}
		}
	}
	return leaked, nil
}

const redactUsage = `usage: tunnelbench redact [--keep-labels k1,k2] [--write-map] FILE...

Writes FILE.public.<ext> next to each run report, repeat summary, inspect
snapshot, inspect diff or combined report (JSON, Markdown or text), with host
names, proxy hosts, URL hosts and query strings, IP addresses, label values,
image digests and container IDs replaced, and path fields (results-dir,
ca-file, baseline, root), absolute or relative, cut to their last element,
also where the same path appears in text. Numbers, statuses, metrics, tool
version, OS/kernel/CPU, sysctl values, run IDs and roles are kept. The same value gets the same placeholder in every file given together;
give the JSON files together with the Markdown made from them. Originals are
never modified.

  --keep-labels k1,k2  keep these label values
  --write-map          also write redact-map.json with every original and its
                       placeholder: that file must NOT be published
`

func runRedact(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var keep string
	var writeMap bool
	fs.StringVar(&keep, "keep-labels", "", "")
	fs.BoolVar(&writeMap, "write-map", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, redactUsage)
			return exitPass
		}
		fmt.Fprintf(stderr, "error: %v\n\n%s", err, redactUsage)
		return exitUsage
	}
	if fs.NArg() == 0 {
		fmt.Fprintf(stderr, "error: no input files\n\n%s", redactUsage)
		return exitUsage
	}
	r := newRedactState(splitList(keep))
	var inputs []*redactInput
	labels := map[string]string{}
	for _, p := range fs.Args() {
		if strings.Contains(filepath.Base(p), ".public.") {
			fmt.Fprintf(stderr, "error: %s is already a redacted copy\n", p)
			return exitUsage
		}
		b, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitUsage
		}
		in := &redactInput{path: p, out: publicName(p)}
		if strings.EqualFold(filepath.Ext(p), ".json") {
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.UseNumber()
			if in.tree, err = decodeOrdered(dec); err != nil {
				fmt.Fprintf(stderr, "error: %s: not valid JSON: %v\n", p, err)
				return exitUsage
			}
			in.isJSON = true
			collectLabels(in.tree, labels)
		} else {
			in.text = string(b)
		}
		inputs = append(inputs, in)
	}
	// Phase 1: collect every original from every input, and the host in
	// the inputs' own names.
	r.phase = 1
	for _, in := range inputs {
		r.inspectNames(filepath.Base(in.path))
		if in.isJSON {
			r.walk(in.tree, "")
		} else {
			r.text(in.text)
		}
	}
	r.allocate()
	// Phase 2: rewrite. A public copy's name carries the placeholder too.
	r.phase = 2
	byOut := map[string]string{}
	for _, in := range inputs {
		in.out = publicName(filepath.Join(filepath.Dir(in.path), r.inspectNames(filepath.Base(in.path))))
		if first, dup := byOut[in.out]; dup {
			fmt.Fprintf(stderr, "error: %s and %s would write the same public copy %s; nothing was written\n", first, in.path, in.out)
			return exitUsage
		}
		byOut[in.out] = in.path
	}
	var outputs []string
	// discard removes every copy written so far: after a failure they would
	// stay on disk without the leak check.
	discard := func() {
		for _, o := range outputs {
			if err := removeFile(o); err != nil {
				fmt.Fprintf(stderr, "error: removing the unchecked copy %s FAILED, it is STILL on disk: %v\n", o, err)
				continue
			}
			fmt.Fprintf(stderr, "removed %s: it was not checked for leaks\n", o)
		}
	}
	for _, in := range inputs {
		var out []byte
		if in.isJSON {
			var b bytes.Buffer
			encodeOrdered(&b, r.walk(in.tree, ""), "")
			b.WriteByte('\n')
			out = b.Bytes()
		} else {
			out = []byte(r.text(r.labelPairs(in.text, labels)))
		}
		if err := os.WriteFile(in.out, out, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: writing %s: %v\n", in.out, err)
			if fi, err := os.Lstat(in.out); err == nil && fi.Mode().IsRegular() {
				outputs = append(outputs, in.out) // partly written: unchecked too
			}
			discard()
			return exitFail
		}
		outputs = append(outputs, in.out)
		fmt.Fprintf(stdout, "redacted: %s -> %s\n", in.path, in.out)
	}
	counts := map[string]int{}
	for _, m := range r.order {
		counts[m.Category]++
	}
	cats := make([]string, 0, len(counts))
	for c := range counts {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	var parts []string
	for _, c := range cats {
		parts = append(parts, fmt.Sprintf("%d %s", counts[c], c))
	}
	fmt.Fprintf(stderr, "redact: replaced %s (values not shown)\n", strings.Join(parts, ", "))
	code := exitPass
	if writeMap {
		mp := filepath.Join(filepath.Dir(fs.Arg(0)), "redact-map.json")
		b, _ := json.MarshalIndent(r.order, "", "  ")
		if err := os.WriteFile(mp, append(b, '\n'), 0o600); err != nil {
			fmt.Fprintf(stderr, "error: writing %s: %v\n", mp, err)
			code = exitFail // the copies are still checked below
		} else {
			fmt.Fprintf(stderr, "WARNING: %s maps every placeholder back to its original value; do NOT publish it\n", mp)
		}
	}
	leaked, err := checkLeaks(outputs, r.order)
	if err != nil {
		fmt.Fprintf(stderr, "error: safety check: %v\n", err)
		discard()
		return exitFail
	}
	if len(leaked) > 0 {
		for _, l := range leaked {
			if err := removeFile(l.path); err != nil {
				fmt.Fprintf(stderr, "LEAK: %s still contains an original value (a %s); removing it FAILED, the leaking file is STILL on disk: %v\n", l.path, l.category, err)
				continue
			}
			fmt.Fprintf(stderr, "LEAK: %s still contains an original value (a %s); the file was removed\n", l.path, l.category)
		}
		return exitFail
	}
	return code
}
