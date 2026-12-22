package portagent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"reflect"
	"strings"
	"testing"
)

func TestHostPatterns(t *testing.T) {
	want := []string{"a.b.example.com", "*.b.example.com", "*.*.example.com", "*.*.*.com", "*.*.*.*"}
	if got := hostPatterns("a.b.example.com"); !reflect.DeepEqual(got, want) {
		t.Errorf("hostPatterns = %q", got)
	}
	for in, w := range map[string]string{"Example.COM.": "example.com", "example.com:8443": "example.com", " a ": "a", "": ""} {
		if got := normalizeHost(in); got != w {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, w)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	allow := []string{"*.example.com", "Other.net"}
	for host, want := range map[string]bool{"a.example.com": true, "b.a.example.com": true, "*.example.com": true, "example.com": false,
		"other.net": true, "notexample.com": false, "*": false} {
		if got := hostAllowed(allow, host); got != want {
			t.Errorf("hostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
	if !hostAllowed(nil, "anything.test") {
		t.Error("an empty list must allow everything")
	}
}

// Two CMDdy instances on one port: the first in the config file wins a name both claim.
func TestAssign(t *testing.T) {
	a, b, lim := &Client{Order: 0}, &Client{Order: 1}, &Client{Order: 2, AllowHosts: []string{"*.c.test"}}
	web := func(def bool, hosts ...string) Forward {
		return Forward{Port: 443, ByHost: true, Hosts: hosts, Default: def}
	}
	mk := func(c *Client, f Forward) *claim { return &claim{c, f, &ForwardStatus{OK: true}} }
	ca := mk(a, web(false, "a.test", "*.shared.test"))
	cb := mk(b, web(true, "a.test", "x.shared.test"))
	cl := mk(lim, web(true, "www.c.test", "bank.test"))
	raw := mk(b, Forward{Port: 443})
	r := assign([]*claim{ca, cb, cl, raw})
	for host, want := range map[string]*claim{"a.test": ca, "y.shared.test": ca, "x.shared.test": cb, "www.c.test": cl, "unknown.test": cb, "": cb} {
		if got := r.lookup(host); got != want {
			t.Errorf("lookup(%q) went to the wrong instance", host)
		}
	}
	if !reflect.DeepEqual(cb.st.Conflicts, []string{"a.test"}) || !cb.st.OK {
		t.Errorf("second instance: %+v", cb.st)
	}
	if !reflect.DeepEqual(cl.st.Denied, []string{"bank.test", "*"}) {
		t.Errorf("limited instance: %+v", cl.st)
	}
	if raw.st.OK || raw.st.Error == "" {
		t.Error("a whole-port claim was accepted on a port shared by hostname")
	}

	// A whole port has one owner, and limited instances can't take the web ports whole.
	c1, c2, c3 := mk(lim, Forward{Port: 443}), mk(a, Forward{Port: 443}), mk(b, web(false, "b.test"))
	if r := assign([]*claim{c1, c2, c3}); r.raw != c2 || c1.st.OK || c3.st.OK {
		t.Errorf("whole port: %+v %+v %+v", c1.st, c2.st, c3.st)
	}
}

func TestPeekHost(t *testing.T) {
	send := func(f func(c net.Conn)) (string, []byte, bool, error) {
		cl, srv := net.Pipe()
		defer srv.Close()
		go func() { f(cl); _ = cl.Close() }()
		return peekHost(srv)
	}
	host, head, isTLS, err := send(func(c net.Conn) {
		_ = tls.Client(c, &tls.Config{ServerName: "Site.Example.com"}).Handshake()
	})
	if err != nil || host != "site.example.com" || !isTLS || len(head) < 100 || head[0] != 0x16 {
		t.Errorf("TLS: %q %d bytes %v %v", host, len(head), isTLS, err)
	}
	req := "GET /x HTTP/1.1\r\nHost: web.example.com:80\r\nCookie: a=b\r\n\r\n"
	host, head, isTLS, err = send(func(c net.Conn) { _, _ = c.Write([]byte(req)) })
	if err != nil || host != "web.example.com" || isTLS || string(head) != req {
		t.Errorf("HTTP: %q %q %v %v", host, head, isTLS, err)
	}
	if _, _, _, err = send(func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-x\r\n\r\n")) }); err == nil {
		t.Error("another protocol was accepted")
	}
}

// Key derivation against RFC 9001, appendix A.1.
func TestQUICInitialKeys(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	key, iv, hp, err := quicClientKeys(dcid)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, want string
		got        []byte
	}{{"key", "1f369613dd76d5467730efcbe3b1a22d", key}, {"iv", "fa044b2f42a3fd3b46fb255c", iv}, {"hp", "9f50449e04a0e810283a1e9933adedd2", hp}} {
		if hex.EncodeToString(c.got) != c.want {
			t.Errorf("%s = %x, want %s", c.name, c.got, c.want)
		}
	}
}

// quicClientHello returns the ClientHello of a QUIC client.
func quicClientHello(t *testing.T, name string) []byte {
	t.Helper()
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}})
	q.SetTransportParameters([]byte{})
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	var out []byte
	for {
		ev := q.NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			return out
		}
		if ev.Kind == tls.QUICWriteData {
			out = append(out, ev.Data...)
		}
	}
}

// quicInitial builds a protected client Initial datagram with one CRYPTO frame.
func quicInitial(t *testing.T, dcid []byte, pn byte, off int, data []byte) []byte {
	t.Helper()
	key, iv, hp, err := quicClientKeys(dcid)
	if err != nil {
		t.Fatal(err)
	}
	v2 := func(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)|0x4000) }
	plain := append([]byte{0x01, 0x06}, v2(off)...)
	plain = append(append(plain, v2(len(data))...), data...)
	if n := 1100 - len(plain); n > 0 {
		plain = append(plain, make([]byte, n)...)
	}
	h := append([]byte{0xc0, 0, 0, 0, 1, byte(len(dcid))}, dcid...)
	h = append(h, 0, 0) // no source connection ID, no token
	h = append(h, v2(1+len(plain)+16)...)
	pnAt := len(h)
	h = append(h, pn)
	nonce := bytes.Clone(iv)
	nonce[len(nonce)-1] ^= pn
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	pkt := aead.Seal(bytes.Clone(h), nonce, plain, h)
	hb, _ := aes.NewCipher(hp)
	mask := make([]byte, 16)
	hb.Encrypt(mask, pkt[pnAt+4:pnAt+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnAt] ^= mask[1]
	return pkt
}

func TestQUICSniffer(t *testing.T) {
	hello := quicClientHello(t, "h3.example.com")
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	var q quicSniffer
	host, pkts, done := q.add("whole", quicInitial(t, dcid, 0, 0, hello))
	if !done || host != "h3.example.com" || len(pkts) != 1 {
		t.Fatalf("one datagram: %q %d %v", host, len(pkts), done)
	}
	// Split over two datagrams that arrive in the wrong order.
	n := len(hello) / 2
	if _, _, done = q.add("split", quicInitial(t, dcid, 1, n, hello[n:])); done {
		t.Fatal("finished without the start of the ClientHello")
	}
	host, pkts, done = q.add("split", quicInitial(t, dcid, 0, 0, hello[:n]))
	if !done || host != "h3.example.com" || len(pkts) != 2 {
		t.Fatalf("two datagrams: %q %d %v", host, len(pkts), done)
	}
	if len(q.pending) != 0 {
		t.Errorf("%d clients left waiting", len(q.pending))
	}
	for _, bad := range [][]byte{nil, {0xc0}, []byte(strings.Repeat("x", 1200)), append([]byte{0xc0, 0, 0, 0, 1, 255}, make([]byte, 40)...)} {
		if _, _, done := q.add("bad", bad); done || len(q.pending) != 0 {
			t.Errorf("a datagram that is no QUIC Initial was kept: %x", bad[:min(len(bad), 8)])
		}
	}
}
