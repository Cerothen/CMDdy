package portagent

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

var proxySig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// WriteProxyHeader writes a PROXY protocol v2 header for a TCP connection from src to
// dst. A nil or non-TCP src gives a LOCAL header (no address).
func WriteProxyHeader(w io.Writer, src, dst net.Addr) error {
	hdr := append([]byte{}, proxySig...)
	s, _ := src.(*net.TCPAddr)
	if s == nil || s.IP == nil {
		_, err := w.Write(append(hdr, 0x20, 0x00, 0x00, 0x00))
		return err
	}
	d, _ := dst.(*net.TCPAddr)
	dIP, dPort := net.IPv4zero, 0
	if d != nil && d.IP != nil {
		dIP, dPort = d.IP, d.Port
	}
	var body []byte
	if s4, d4 := s.IP.To4(), dIP.To4(); s4 != nil && d4 != nil {
		hdr = append(hdr, 0x21, 0x11) // PROXY, TCP over IPv4
		body = append(append(body, s4...), d4...)
	} else {
		hdr = append(hdr, 0x21, 0x21) // PROXY, TCP over IPv6
		body = append(append(body, s.IP.To16()...), dIP.To16()...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(s.Port))
	body = binary.BigEndian.AppendUint16(body, uint16(dPort))
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(body)))
	_, err := w.Write(append(hdr, body...))
	return err
}

// ReadProxyHeader reads the header WriteProxyHeader wrote and returns its source and
// destination (both nil for a LOCAL header).
func ReadProxyHeader(r io.Reader) (src, dst *net.TCPAddr, err error) {
	var h [16]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return nil, nil, err
	}
	if string(h[:12]) != string(proxySig) || h[12]>>4 != 2 {
		return nil, nil, errors.New("not a PROXY v2 header")
	}
	n := int(binary.BigEndian.Uint16(h[14:16]))
	if n > 512 {
		return nil, nil, errors.New("PROXY header too long")
	}
	body := make([]byte, n)
	if _, err = io.ReadFull(r, body); err != nil {
		return nil, nil, err
	}
	if h[12]&0x0F == 0 { // LOCAL
		return nil, nil, nil
	}
	switch h[13] {
	case 0x11:
		if n < 12 {
			return nil, nil, errors.New("short PROXY header")
		}
		src = &net.TCPAddr{IP: net.IP(body[0:4]), Port: int(binary.BigEndian.Uint16(body[8:10]))}
		dst = &net.TCPAddr{IP: net.IP(body[4:8]), Port: int(binary.BigEndian.Uint16(body[10:12]))}
	case 0x21:
		if n < 36 {
			return nil, nil, errors.New("short PROXY header")
		}
		src = &net.TCPAddr{IP: net.IP(body[0:16]), Port: int(binary.BigEndian.Uint16(body[32:34]))}
		dst = &net.TCPAddr{IP: net.IP(body[16:32]), Port: int(binary.BigEndian.Uint16(body[34:36]))}
	default:
		return nil, nil, errors.New("unsupported PROXY address family")
	}
	return src, dst, nil
}
