package portagent

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

func TestWGKeys(t *testing.T) {
	priv, pub, err := GenerateWGKey()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := WGPublicKey(priv); err != nil || again != pub {
		t.Fatalf("public key %q %v, want %q", again, err, pub)
	}
	// RFC 7748 test vector (Alice).
	got, err := WGPublicKey("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=")
	if err != nil || got != "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" {
		t.Errorf("X25519 vector: %q %v", got, err)
	}
	if _, err := WGPublicKey("short"); err == nil {
		t.Error("an invalid key was accepted")
	}
	if h, err := hexKey(pub); err != nil || len(h) != 64 {
		t.Errorf("hex key %q %v", h, err)
	}
}

func TestSSHKey(t *testing.T) {
	priv, auth, err := GenerateSSHKey("test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(priv, "OPENSSH PRIVATE KEY") || !strings.HasPrefix(auth, "ssh-ed25519 ") {
		t.Fatalf("key %q / %q", priv[:30], auth)
	}
	if again, err := SSHPublicKey(priv); err != nil || strings.TrimSpace(again) != strings.TrimSpace(auth) {
		t.Errorf("SSHPublicKey = %q %v", again, err)
	}
}

func TestConfigRoundTrip(t *testing.T) {
	c := Config{PrivateKey: "k", Address: "10.0.0.2", PeerKey: "p", PeerIP: "10.0.0.1", Port: 8443, HostKey: "-----BEGIN-----\nx\n", ClientKey: "ssh-ed25519 AAAA"}
	enc := EncodeConfig(c)
	if strings.ContainsAny(enc, " \n\"'") {
		t.Errorf("encoded config is not safe for -ldflags -X: %q", enc)
	}
	got, err := DecodeConfig(enc)
	if err != nil || got != c {
		t.Fatalf("round trip %+v %v", got, err)
	}
	if _, err := DecodeConfig(""); err == nil {
		t.Error("an empty config was accepted")
	}
}

func TestProxyHeaderRoundTrip(t *testing.T) {
	cases := []struct{ src, dst *net.TCPAddr }{
		{&net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 51000}, &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 40000}, &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 80}},
	}
	for _, c := range cases {
		var b bytes.Buffer
		if err := WriteProxyHeader(&b, c.src, c.dst); err != nil {
			t.Fatal(err)
		}
		b.WriteString("GET /")
		src, dst, err := ReadProxyHeader(&b)
		if err != nil || !src.IP.Equal(c.src.IP) || src.Port != c.src.Port || !dst.IP.Equal(c.dst.IP) || dst.Port != c.dst.Port {
			t.Fatalf("round trip %v %v %v", src, dst, err)
		}
		if b.String() != "GET /" {
			t.Errorf("the header read too much: %q left", b.String())
		}
	}
	var b bytes.Buffer
	_ = WriteProxyHeader(&b, nil, nil)
	if src, _, err := ReadProxyHeader(&b); err != nil || src != nil {
		t.Errorf("LOCAL header: %v %v", src, err)
	}
	if _, _, err := ReadProxyHeader(strings.NewReader("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Error("plain HTTP was read as a PROXY header")
	}
}

func TestListenAddr(t *testing.T) {
	for in, want := range map[string]string{"": ":443", "0.0.0.0": ":443", "*": ":443", "127.0.0.1": "127.0.0.1:443", "[::1]": "[::1]:443"} {
		if got := ListenAddr(in, 443); got != want {
			t.Errorf("ListenAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveEndpoint(t *testing.T) {
	if ep, err := ResolveEndpoint("192.0.2.5", 51820); err != nil || ep != "192.0.2.5:51820" {
		t.Errorf("%q %v", ep, err)
	}
	if ep, err := ResolveEndpoint("[2001:db8::5]", 22); err != nil || ep != "[2001:db8::5]:22" {
		t.Errorf("%q %v", ep, err)
	}
}
