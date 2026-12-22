package portagent

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// SharedPort is one UDP socket used by several WireGuard interfaces, so an agent serving
// more than one CMDdy needs a single open port. A handshake initiation goes to the
// interface whose public key its MAC1 field was made for; every other packet carries the
// receiver index that interface chose, learned from the handshake packets it sent.
type SharedPort struct {
	Port int
	real conn.Bind

	mu    sync.Mutex
	subs  map[*subBind]struct{}
	index map[uint32]*indexEntry
}

type indexEntry struct {
	to   *subBind
	seen time.Time
}

// indexIdle is how long an unused receiver index is kept (WireGuard sessions end after 3 minutes).
const indexIdle = 10 * time.Minute

// OpenShared opens UDP port port (0 = any) for several interfaces.
func OpenShared(port int) (*SharedPort, error) {
	p := &SharedPort{real: conn.NewDefaultBind(), subs: map[*subBind]struct{}{}, index: map[uint32]*indexEntry{}}
	fns, actual, err := p.real.Open(uint16(port))
	if err != nil {
		return nil, err
	}
	// On a host without IPv6 the library reports port 0 although IPv4 is open.
	if p.Port = int(actual); p.Port == 0 {
		p.Port = port
	}
	for _, fn := range fns {
		go p.receive(fn)
	}
	return p, nil
}

// Close releases the UDP port. Close the interfaces first.
func (p *SharedPort) Close() { _ = p.real.Close() }

func (p *SharedPort) receive(fn conn.ReceiveFunc) {
	n := p.real.BatchSize()
	bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
	for i := range bufs {
		bufs[i] = make([]byte, device.MaxMessageSize)
	}
	fails := 0
	for {
		c, err := fn(bufs, sizes, eps)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Transient errors, such as an ICMP message reported on the socket.
			if fails++; fails > 100 {
				time.Sleep(100 * time.Millisecond)
			}
			continue
		}
		fails = 0
		for i := 0; i < c; i++ {
			if sizes[i] > 0 {
				p.route(bufs[i][:sizes[i]], eps[i])
			}
		}
	}
}

func (p *SharedPort) route(b []byte, ep conn.Endpoint) {
	if len(b) < device.MinMessageSize {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var to *subBind
	at := 4 // receiver index of transport data and cookie replies
	switch binary.LittleEndian.Uint32(b) {
	case device.MessageInitiationType:
		if len(b) != device.MessageInitiationSize {
			return
		}
		for s := range p.subs {
			if s.mac1.CheckMAC1(b) {
				to = s
				break
			}
		}
	case device.MessageResponseType:
		at = 8
		fallthrough
	default:
		if e := p.index[binary.LittleEndian.Uint32(b[at:])]; e != nil {
			e.seen = time.Now()
			to = e.to
		}
	}
	if to == nil {
		return
	}
	select {
	case to.in <- inPacket{append([]byte(nil), b...), ep}:
	default: // a full queue drops packets like a full socket buffer does
	}
}

// learn remembers which interface chose a receiver index.
func (p *SharedPort) learn(idx uint32, s *subBind) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, e := range p.index {
		if now.Sub(e.seen) > indexIdle {
			delete(p.index, k)
		}
	}
	p.index[idx] = &indexEntry{s, now}
}

// bind returns the socket for the interface with public key pub (base64).
func (p *SharedPort) bind(pub string) (conn.Bind, error) {
	k, err := decodeKey(pub)
	if err != nil {
		return nil, err
	}
	s := &subBind{port: p, in: make(chan inPacket, 1024)}
	s.mac1.Init(device.NoisePublicKey(k))
	return s, nil
}

type inPacket struct {
	b  []byte
	ep conn.Endpoint
}

// subBind is the part of a SharedPort one WireGuard interface sees.
type subBind struct {
	port *SharedPort
	mac1 device.CookieChecker
	in   chan inPacket
	done chan struct{} // guarded by port.mu; nil while closed
}

// subBatch limits the packets per call: each one costs the interface a 64 KB buffer.
const subBatch = 16

func (s *subBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	s.port.mu.Lock()
	defer s.port.mu.Unlock()
	if s.done != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	done := make(chan struct{})
	s.done = done
	s.port.subs[s] = struct{}{}
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n := 0
		put := func(p inPacket) {
			sizes[n], eps[n] = copy(bufs[n], p.b), p.ep
			n++
		}
		select {
		case <-done:
			return 0, net.ErrClosed
		case p := <-s.in:
			put(p)
		}
		for n < len(bufs) {
			select {
			case p := <-s.in:
				put(p)
			default:
				return n, nil
			}
		}
		return n, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(s.port.Port), nil
}

// Close detaches the interface; the shared socket stays open for the others.
func (s *subBind) Close() error {
	s.port.mu.Lock()
	defer s.port.mu.Unlock()
	if s.done == nil {
		return nil
	}
	close(s.done)
	s.done = nil
	delete(s.port.subs, s)
	for k, e := range s.port.index {
		if e.to == s {
			delete(s.port.index, k)
		}
	}
	return nil
}

func (s *subBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, b := range bufs {
		if len(b) < 8 {
			continue
		}
		if t := binary.LittleEndian.Uint32(b); t == device.MessageInitiationType || t == device.MessageResponseType {
			s.port.learn(binary.LittleEndian.Uint32(b[4:]), s)
		}
	}
	return s.port.real.Send(bufs, ep)
}

func (s *subBind) SetMark(uint32) error                          { return nil }
func (s *subBind) ParseEndpoint(x string) (conn.Endpoint, error) { return s.port.real.ParseEndpoint(x) }
func (s *subBind) BatchSize() int                                { return min(subBatch, s.port.real.BatchSize()) }
