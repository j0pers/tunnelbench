package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

// exitIPCheck asks --exit-ip-url, through the proxy, which address the
// proxy exits from. It runs once, in preflight, and only when the flag is
// given: by default nothing but the file server is contacted.
type exitIPCheck struct {
	d      *Dialer  // same proxy and credentials; the target is --exit-ip-url
	expect []net.IP // --expect-exit-ip; empty: report only
}

// parseExitIPFlags checks --exit-ip-url and --expect-exit-ip.
func parseExitIPFlags(rawURL, expect string, direct bool) (*url.URL, []net.IP, error) {
	if rawURL == "" {
		if expect != "" {
			return nil, nil, errors.New("--expect-exit-ip needs --exit-ip-url, the address that reports the exit IP")
		}
		return nil, nil, nil
	}
	if direct {
		return nil, nil, errors.New("--exit-ip-url checks a proxy's exit; a --direct run has no proxy")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, nil, errors.New("--exit-ip-url must be an http:// or https:// URL without credentials")
	}
	var ips []net.IP
	if expect != "" {
		for _, s := range strings.Split(expect, ",") {
			ip := net.ParseIP(strings.TrimSpace(s))
			if ip == nil {
				return nil, nil, fmt.Errorf("--expect-exit-ip: %q is not an IP address", strings.TrimSpace(s))
			}
			ips = append(ips, ip)
		}
	}
	return u, ips, nil
}

// exitIPMaxBody bounds the answer: an IP in plain text, maybe a newline.
const exitIPMaxBody = 256

// observe fetches the exit IP once through a fresh tunnel and checks it.
func (x *exitIPCheck) observe(ctx context.Context) (string, error) {
	conn, _, err := x.d.Open(ctx)
	if err != nil {
		return "", explainOpenError(x.d, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(headerTimeout))
	br, cr := newResponseReader(conn, 4096)
	if _, err := io.WriteString(conn, x.d.buildGET("")); err != nil {
		return "", x.d.wrap("request_write_error", err)
	}
	resp, _, err := x.d.readResponse(br, cr)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("answered %q, expected 200 with the IP as plain text", x.d.red.clean(resp.Status))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, exitIPMaxBody+1))
	if err != nil {
		return "", x.d.classifyBody(err)
	}
	ip := net.ParseIP(strings.TrimSpace(string(body)))
	if len(body) > exitIPMaxBody || ip == nil {
		return "", errors.New("did not answer with an IP address in plain text")
	}
	if len(x.expect) == 0 {
		return ip.String(), nil
	}
	for _, e := range x.expect {
		if e.Equal(ip) {
			return ip.String(), nil
		}
	}
	want := make([]string, len(x.expect))
	for i, e := range x.expect {
		want[i] = e.String()
	}
	return ip.String(), fmt.Errorf("the proxy exits from %s, which is not one of --expect-exit-ip %s; check the proxy access before testing", ip, strings.Join(want, ","))
}
