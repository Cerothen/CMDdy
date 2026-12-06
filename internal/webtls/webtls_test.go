package webtls

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAutoCAAndListener(t *testing.T) {
	dir := t.TempDir()
	m, err := NewAuto(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"ca.crt", "ca.key", "server.crt", "server.key"} {
		if _, err := os.Stat(filepath.Join(dir, "ui-tls", f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	st, _ := os.Stat(filepath.Join(dir, "ui-tls", "ca.key"))
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // Windows has no Unix modes
		t.Fatalf("ca.key mode %v", st.Mode())
	}
	inf := m.Info()
	if inf.Mode != "auto" || inf.CAFingerprint == "" || !strings.Contains(strings.Join(inf.Names, ","), "127.0.0.1") {
		t.Fatalf("info %+v", inf)
	}

	// A second manager reuses the same CA and certificate.
	m2, err := NewAuto(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Info().CAFingerprint != inf.CAFingerprint {
		t.Fatal("CA changed on restart")
	}

	ln, err := m.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			io.WriteString(w, "tls")
		} else {
			io.WriteString(w, "plain")
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	addr := ln.Addr().String()

	pool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(m.CAFile())
	pool.AppendCertsFromPEM(caPEM)
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := cl.Get("https://" + addr + "/x")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "tls" {
		t.Fatalf("https got %q", b)
	}
	// Plain HTTP from loopback is still served.
	resp, err = http.Get("http://" + addr + "/x")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "plain" {
		t.Fatalf("loopback http got %q", b)
	}
}

func TestRedirectPlain(t *testing.T) {
	a, b := net.Pipe()
	go func() {
		io.WriteString(a, "GET /routes?x=1 HTTP/1.1\r\nHost: fw.lan:8443\r\n\r\n")
	}()
	done := make(chan string)
	go func() {
		buf, _ := io.ReadAll(a)
		done <- string(buf)
	}()
	pc := &peekedConn{Conn: b}
	pc.r = newReader(b)
	redirectPlain(pc)
	out := <-done
	if !strings.Contains(out, "308") || !strings.Contains(out, "Location: https://fw.lan:8443/routes?x=1") {
		t.Fatalf("got %q", out)
	}
}

func TestCovers(t *testing.T) {
	if !covers("a,b,c", "a,c") || covers("a,b", "a,d") {
		t.Fatal("covers")
	}
}
