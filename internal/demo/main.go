// Command demo runs a local HTTP CONNECT proxy and a local file server on
// 127.0.0.1, for recording the README demo (docs/demo.tape) without any real
// host. It is not a proxy to use for anything else: it only connects to
// loopback addresses (127.0.0.0/8, ::1).
//
//	go run ./internal/demo   # proxy 127.0.0.1:18080 (user demo, password demo), files 127.0.0.1:18081
package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

func main() {
	proxyAddr := flag.String("proxy", "127.0.0.1:18080", "proxy listen address")
	fileAddr := flag.String("files", "127.0.0.1:18081", "file server listen address")
	size := flag.Int64("size", 100<<20, "size of /100MiB.bin in bytes")
	flag.Parse()

	files := http.NewServeMux()
	files.HandleFunc("/100MiB.bin", func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "100MiB.bin", time.Time{}, &zeros{size: *size})
	})
	go func() { log.Fatal(http.ListenAndServe(*fileAddr, files)) }()

	ln, err := net.Listen("tcp", *proxyAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("proxy http://%s (demo/demo), file http://%s/100MiB.bin", *proxyAddr, *fileAddr)
	log.Fatal(http.Serve(ln, http.HandlerFunc(connect)))
}

var wantAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte("demo:demo"))

// connect serves one CONNECT request to a loopback target.
func connect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Proxy-Authorization") != wantAuth {
		w.Header().Set("Proxy-Authenticate", `Basic realm="demo"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	host, _, err := net.SplitHostPort(r.Host)
	ip, perr := netip.ParseAddr(host)
	if err != nil || (host != "localhost" && (perr != nil || !ip.Unmap().IsLoopback())) {
		http.Error(w, "the demo proxy only connects to loopback addresses", http.StatusForbidden)
		return
	}
	up, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, buf) // buf holds anything the client sent after the request
		if c, ok := up.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()
	_, _ = io.Copy(conn, up)
	_ = conn.Close()
	wg.Wait()
}

// zeros is a seekable file of size zero bytes, without holding it in memory.
type zeros struct{ size, off int64 }

func (z *zeros) Read(p []byte) (int, error) {
	if z.off >= z.size {
		return 0, io.EOF
	}
	n := int64(len(p))
	if rest := z.size - z.off; n > rest {
		n = rest
	}
	clear(p[:n])
	z.off += n
	return int(n), nil
}

func (z *zeros) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		off += z.off
	case io.SeekEnd:
		off += z.size
	}
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	z.off = off
	return off, nil
}
