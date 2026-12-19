package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The demo proxy refuses wrong credentials and any target off this machine.
func TestConnectRefuses(t *testing.T) {
	for _, c := range []struct {
		host, auth string
		want       int
	}{
		{"127.0.0.1:1", "", http.StatusProxyAuthRequired},
		{"example.com:443", wantAuth, http.StatusForbidden},
		{"10.0.0.1:80", wantAuth, http.StatusForbidden},
		{"[::ffff:10.0.0.1]:80", wantAuth, http.StatusForbidden},
		{"127.0.0.2:1", wantAuth, http.StatusBadGateway}, // loopback: allowed, nothing listens
	} {
		r := httptest.NewRequest(http.MethodConnect, "http://"+c.host, nil)
		r.Host = c.host
		if c.auth != "" {
			r.Header.Set("Proxy-Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		connect(w, r)
		if w.Code != c.want {
			t.Errorf("CONNECT %s: %d, want %d", c.host, w.Code, c.want)
		}
	}
}

// The file answers a Range request with exactly the bytes asked for.
func TestZerosServesRanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "f.bin", time.Time{}, &zeros{size: 1000})
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Range", "bytes=990-")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusPartialContent || len(b) != 10 || strings.Trim(string(b), "\x00") != "" {
		t.Errorf("status %d, %d bytes", resp.StatusCode, len(b))
	}
}
