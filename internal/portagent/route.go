package portagent

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Reading which hostname a new connection is for, without decrypting it: the server name
// of a TLS or QUIC ClientHello, or the Host header of a plain HTTP request.

const (
	peekTimeout = 5 * time.Second
	peekLimit   = 32 << 10 // bytes read while looking for the hostname
	helloLimit  = 16 << 10 // largest ClientHello taken from QUIC packets
)

// normalizeHost lowercases a hostname and drops a port and a trailing dot.
func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return strings.TrimSuffix(h, ".")
}

// hostPatterns returns the names that can serve host, most specific first: the name
// itself, then wildcards from the left like Caddy matches them ("*.example.com" is one
// label deep).
func hostPatterns(host string) []string {
	if host == "" {
		return nil
	}
	out := []string{host}
	labels := strings.Split(host, ".")
	for i := range labels {
		labels[i] = "*"
		out = append(out, strings.Join(labels, "."))
	}
	return out
}

// hostAllowed reports whether an allow_hosts list lets a CMDdy serve host. An empty list
// allows everything; "*.example.com" allows every name below example.com.
func hostAllowed(allow []string, host string) bool {
	if len(allow) == 0 {
		return true
	}
	for _, a := range allow {
		a = normalizeHost(a)
		if a == host || a == "*" || (strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:])) {
			return true
		}
	}
	return false
}

// recorder keeps what is read from a connection, so it can be passed on afterwards.
type recorder struct {
	r   io.Reader
	buf bytes.Buffer
}

func (r *recorder) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.buf.Write(p[:n])
	return n, err
}

// peekHost reads the start of c and returns the hostname it asks for ("" = none given),
// the bytes read and whether it is TLS.
func peekHost(c net.Conn) (host string, head []byte, isTLS bool, err error) {
	_ = c.SetReadDeadline(time.Now().Add(peekTimeout))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	rec := &recorder{r: io.LimitReader(c, peekLimit)}
	br := bufio.NewReader(rec)
	first, err := br.Peek(1)
	if err != nil {
		return "", nil, false, err
	}
	if first[0] == 0x16 { // TLS handshake record
		host, err = helloHost(br)
		return host, rec.buf.Bytes(), true, err
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return "", nil, false, err
	}
	return normalizeHost(req.Host), rec.buf.Bytes(), false, nil
}

var errHelloRead = errors.New("ClientHello read")

// helloHost returns the server name of the TLS ClientHello in r.
func helloHost(r io.Reader) (string, error) {
	host := ""
	err := tls.Server(readOnlyConn{r}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { // #nosec G402 -- never completes a handshake
		host = normalizeHost(h.ServerName)
		return nil, errHelloRead
	}}).Handshake()
	if errors.Is(err, errHelloRead) {
		return host, nil
	}
	if err == nil {
		err = errors.New("no ClientHello")
	}
	return "", err
}

// readOnlyConn lets crypto/tls read a ClientHello; what it writes is dropped.
type readOnlyConn struct{ r io.Reader }

func (c readOnlyConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (readOnlyConn) Write(p []byte) (int, error)      { return len(p), nil }
func (readOnlyConn) Close() error                     { return nil }
func (readOnlyConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (readOnlyConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (readOnlyConn) SetDeadline(time.Time) error      { return nil }
func (readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

// refuse answers a connection for a hostname no CMDdy serves and closes it.
func refuse(c net.Conn, isTLS bool) {
	_ = c.SetWriteDeadline(time.Now().Add(peekTimeout))
	if isTLS {
		_, _ = c.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x70}) // fatal alert: unrecognized_name
	} else {
		_, _ = io.WriteString(c, "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}
	_ = c.Close()
}

// ---------- QUIC ----------

const (
	quicV1          = 1
	quicMaxPackets  = 16   // datagrams kept per client until its ClientHello is complete
	quicMaxPending  = 1024 // clients with an incomplete ClientHello
	quicClientLabel = "client in"
)

// quicV1Salt is the initial salt of QUIC version 1 (RFC 9001, section 5.2).
var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// quicSniffer collects each new client's Initial packets until they hold a whole
// ClientHello, which can take more than one datagram. Used by one goroutine.
type quicSniffer struct{ pending map[string]*quicHello }

type quicHello struct {
	started time.Time
	packets [][]byte
	crypto  []byte // ClientHello bytes, filled in as they arrive
	have    []bool
}

// add takes a datagram from a client without a flow. done is true once the hostname is
// known; packets are then the datagrams to pass on.
func (q *quicSniffer) add(client string, pkt []byte) (host string, packets [][]byte, done bool) {
	now := time.Now()
	h := q.pending[client]
	if h != nil && now.Sub(h.started) > peekTimeout {
		delete(q.pending, client)
		h = nil
	}
	frames, ok := quicInitialPayload(pkt)
	if h == nil {
		if !ok {
			return "", nil, false // not the start of a connection
		}
		if len(q.pending) >= quicMaxPending {
			for k, x := range q.pending {
				if now.Sub(x.started) > peekTimeout {
					delete(q.pending, k)
				}
			}
			if len(q.pending) >= quicMaxPending {
				return "", nil, false
			}
		}
		if q.pending == nil {
			q.pending = map[string]*quicHello{}
		}
		h = &quicHello{started: now}
		q.pending[client] = h
	}
	if len(h.packets) >= quicMaxPackets {
		return "", nil, false
	}
	h.packets = append(h.packets, append([]byte(nil), pkt...))
	if ok {
		h.addFrames(frames)
	}
	hello := h.complete()
	if hello == nil {
		return "", nil, false
	}
	delete(q.pending, client)
	// crypto/tls reads the ClientHello from TLS records.
	rec := append([]byte{0x16, 0x03, 0x01}, byte(len(hello)>>8), byte(len(hello)))
	host, err := helloHost(bytes.NewReader(append(rec, hello...)))
	if err != nil {
		return "", nil, false
	}
	return host, h.packets, true
}

// complete returns the ClientHello message once every byte has arrived.
func (h *quicHello) complete() []byte {
	n := 4
	for i := 0; i < n; i++ {
		if i >= len(h.have) || !h.have[i] {
			return nil
		}
		if i == 3 {
			if h.crypto[0] != 1 { // not a ClientHello
				return nil
			}
			if n += int(h.crypto[1])<<16 | int(h.crypto[2])<<8 | int(h.crypto[3]); n > helloLimit {
				return nil
			}
		}
	}
	return h.crypto[:n]
}

// addFrames copies the CRYPTO frames of an Initial packet to their offsets.
func (h *quicHello) addFrames(b []byte) {
	r := quicReader{b: b}
	for len(r.b) > 0 && !r.bad {
		switch t := r.varint(); t {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			r.varint()
			r.varint()
			n := r.varint()
			r.varint()
			for i := uint64(0); i < n && !r.bad; i++ {
				r.varint()
				r.varint()
			}
			if t == 0x03 {
				r.varint()
				r.varint()
				r.varint()
			}
		case 0x06: // CRYPTO
			off := r.varint()
			data := r.take(r.varint())
			end := off + uint64(len(data))
			if r.bad || off > helloLimit || end > helloLimit {
				return
			}
			if grow := int(end) - len(h.crypto); grow > 0 {
				h.crypto = append(h.crypto, make([]byte, grow)...)
				h.have = append(h.have, make([]bool, grow)...)
			}
			copy(h.crypto[off:], data)
			for i := off; i < end; i++ {
				h.have[i] = true
			}
		default:
			return
		}
	}
}

// quicReader reads QUIC fields; bad is set when the data ends early.
type quicReader struct {
	b   []byte
	bad bool
}

func (r *quicReader) take(n uint64) []byte {
	if r.bad || n > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *quicReader) byte() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *quicReader) varint() uint64 {
	first := r.byte()
	v := uint64(first & 0x3f)
	for _, b := range r.take(1<<(first>>6) - 1) {
		v = v<<8 | uint64(b)
	}
	return v
}

// quicInitialPayload decrypts the client Initial packet at the start of a datagram. Its
// keys come from the connection ID in the packet itself (RFC 9001, section 5.2).
func quicInitialPayload(d []byte) ([]byte, bool) {
	r := quicReader{b: d}
	first := r.byte()
	version := r.take(4)
	if r.bad || first&0xf0 != 0xc0 || binary.BigEndian.Uint32(version) != quicV1 { // long header, Initial
		return nil, false
	}
	dcid := r.take(uint64(r.byte()))
	r.take(uint64(r.byte())) // source connection ID
	r.take(r.varint())       // token
	length := r.varint()
	pnAt := len(d) - len(r.b)
	body := r.take(length) // packet number and payload
	if r.bad || len(dcid) > 20 || len(body) < 20 {
		return nil, false
	}
	key, iv, hp, err := quicClientKeys(dcid)
	if err != nil {
		return nil, false
	}
	// Remove header protection.
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, false
	}
	mask := make([]byte, aes.BlockSize)
	hpBlock.Encrypt(mask, body[4:20])
	first ^= mask[0] & 0x0f
	pnLen := int(first&0x03) + 1
	header := append([]byte(nil), d[:pnAt+pnLen]...)
	header[0] = first
	nonce := append([]byte(nil), iv...)
	for i := 0; i < pnLen; i++ {
		header[pnAt+i] ^= mask[1+i]
		nonce[len(nonce)-pnLen+i] ^= header[pnAt+i]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, nonce, body[pnLen:], header)
	return plain, err == nil
}

func quicClientKeys(dcid []byte) (key, iv, hp []byte, err error) {
	initial, err := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if err != nil {
		return nil, nil, nil, err
	}
	secret, e0 := expandLabel(initial, quicClientLabel, sha256.Size)
	key, e1 := expandLabel(secret, "quic key", 16)
	iv, e2 := expandLabel(secret, "quic iv", 12)
	hp, e3 := expandLabel(secret, "quic hp", 16)
	return key, iv, hp, errors.Join(e0, e1, e2, e3)
}

// expandLabel is HKDF-Expand-Label of TLS 1.3 with an empty context.
func expandLabel(secret []byte, label string, n int) ([]byte, error) {
	label = "tls13 " + label
	info := string([]byte{byte(n >> 8), byte(n), byte(len(label))}) + label + "\x00"
	return hkdf.Expand(sha256.New, secret, info, n)
}
