// Package notify sends alerts (backend down/up, certificate expiry, bans, Caddy crashes)
// through the providers of github.com/nikoksr/notify, one channel at a time, each with
// its own "when to notify" settings.
package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	netmail "net/mail"
	"net/smtp"
	"strings"
	"sync"
	"time"

	nlib "github.com/nikoksr/notify"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Event is one notification.
type Event struct {
	Kind    string    `json:"kind"`
	Title   string    `json:"title"`
	Message string    `json:"message"`
	Key     string    `json:"key"` // dedup key (kind + host / cert); empty = Kind
	Time    time.Time `json:"time"`
	// Match, when set, decides per channel whether its thresholds are met.
	Match func(models.NotifyWhen) bool `json:"-"`
	// Digest, when set, is one line collected per channel and sent as a summary
	// after the channel's digest time (new bans).
	Digest string `json:"-"`
}

// Store reads channels and records what was sent.
type Store interface {
	NotifyChannels() []models.NotifyChannel
	AddNotifyHistory(models.NotifyHistory) error
}

// Notifier delivers events to the channels that want them.
type Notifier struct {
	store  Store
	client *http.Client

	mu      sync.Mutex
	last    map[string]time.Time // channel ID + "\x00" + key
	digests map[string]*digest   // channel ID + "\x00" + kind
}

type digest struct {
	lines []string
	timer *time.Timer
}

// New creates a notifier; channels are read for every event so changes apply at once.
func New(store Store) *Notifier {
	return &Notifier{store: store, client: &http.Client{Timeout: 15 * time.Second},
		last: map[string]time.Time{}, digests: map[string]*digest{}}
}

// Wants returns the enabled channels that receive kind.
func (n *Notifier) Wants(kind string) []models.NotifyChannel {
	var out []models.NotifyChannel
	for _, c := range n.store.NotifyChannels() {
		if c.Enabled && c.When.Wants(kind) {
			out = append(out, c)
		}
	}
	return out
}

// Notify sends ev to every enabled channel that wants it, unless the same key was sent
// to that channel within its repeat window. It does not block.
func (n *Notifier) Notify(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	key := ev.Key
	if key == "" {
		key = ev.Kind
	}
	for _, c := range n.Wants(ev.Kind) {
		if ev.Match != nil && !ev.Match(c.When) {
			continue
		}
		if ev.Digest != "" {
			n.queueDigest(c, ev)
			continue
		}
		if !n.claim(c, key, ev.Time) {
			continue
		}
		go n.deliver(c, ev)
	}
}

// claim reports whether key may be sent to c now, and records it.
func (n *Notifier) claim(c models.NotifyChannel, key string, t time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	k := c.ID + "\x00" + key
	if last, ok := n.last[k]; ok && c.When.RepeatSeconds > 0 && t.Sub(last) < time.Duration(c.When.RepeatSeconds)*time.Second {
		return false
	}
	if len(n.last) > 10000 { // keys are per host / certificate; drop stale ones
		for k2, v := range n.last {
			if t.Sub(v) > 7*24*time.Hour {
				delete(n.last, k2)
			}
		}
	}
	n.last[k] = t
	return true
}

// Forget clears the repeat window for key on every channel, so the next event with it is sent.
func (n *Notifier) Forget(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k := range n.last {
		if strings.HasSuffix(k, "\x00"+key) {
			delete(n.last, k)
		}
	}
}

func (n *Notifier) queueDigest(c models.NotifyChannel, ev Event) {
	k := c.ID + "\x00" + ev.Kind
	n.mu.Lock()
	defer n.mu.Unlock()
	d := n.digests[k]
	if d == nil {
		d = &digest{}
		n.digests[k] = d
	}
	d.lines = append(d.lines, ev.Digest)
	if d.timer == nil {
		id, kind := c.ID, ev.Kind
		d.timer = time.AfterFunc(time.Duration(c.When.BanDigestSeconds)*time.Second, func() { n.flushDigest(id, kind) })
	}
}

func (n *Notifier) flushDigest(channelID, kind string) {
	k := channelID + "\x00" + kind
	n.mu.Lock()
	d := n.digests[k]
	delete(n.digests, k)
	n.mu.Unlock()
	if d == nil || len(d.lines) == 0 {
		return
	}
	for _, c := range n.Wants(kind) {
		if c.ID != channelID {
			continue
		}
		var b strings.Builder
		for i, l := range d.lines {
			if i == 20 {
				fmt.Fprintf(&b, "...and %d more\n", len(d.lines)-20)
				break
			}
			b.WriteString(l + "\n")
		}
		go n.deliver(c, Event{Kind: kind, Title: digestTitle(kind, len(d.lines)), Message: strings.TrimSpace(b.String()), Time: time.Now()})
	}
}

func digestTitle(kind string, n int) string {
	what := "notification"
	if kind == models.NotifyNewBan {
		what = "new ban"
	}
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

func (n *Notifier) deliver(c models.NotifyChannel, ev Event) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := n.Send(ctx, c, ev)
	rec := models.NotifyHistory{ChannelID: c.ID, Time: time.Now(), Kind: ev.Kind, Title: ev.Title, Message: ev.Message}
	if err != nil {
		rec.Error = err.Error()
		log.Printf("notify %s: %v", c.Name, err)
	}
	if err := n.store.AddNotifyHistory(rec); err != nil {
		log.Printf("notify history: %v", err)
	}
}

// Send delivers ev to one channel synchronously.
func (n *Notifier) Send(ctx context.Context, c models.NotifyChannel, ev Event) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	p := providers[c.Provider]
	if p == nil {
		return fmt.Errorf("unknown provider %q", c.Provider)
	}
	svc, err := p.build(ctx, c.Config, ev, n.client)
	if err != nil {
		return err
	}
	if err := nlib.NewWithServices(svc).Send(ctx, ev.Title, ev.Message); err != nil {
		// The library prefixes "send notification" and joins with new lines.
		msg := strings.TrimSpace(strings.TrimPrefix(err.Error(), nlib.ErrSendNotification.Error()))
		return errors.New(strings.ReplaceAll(msg, "\n", "; "))
	}
	return nil
}

// smtpTLS sends mail over implicit TLS (usually port 465), which the notify mail
// service does not offer.
type smtpTLS struct {
	host, port, user, pass, from string
	to                           []string
}

func (m *smtpTLS) Send(ctx context.Context, subject, message string) error {
	addr := net.JoinHostPort(m.host, m.port)
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, m.host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if m.user != "" {
		if err := cl.Auth(smtp.PlainAuth("", m.user, m.pass, m.host)); err != nil {
			return err
		}
	}
	from := m.from
	if a, err := netmail.ParseAddress(m.from); err == nil {
		from = a.Address
	}
	if err := cl.Mail(from); err != nil {
		return err
	}
	for _, a := range m.to {
		if err := cl.Rcpt(a); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	clean := strings.NewReplacer("\r", " ", "\n", " ")
	msg := "From: " + clean.Replace(m.from) + "\r\nTo: " + clean.Replace(strings.Join(m.to, ", ")) + "\r\nSubject: " + clean.Replace(subject) +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		strings.ReplaceAll(message, "\n", "\r\n") + "\r\n"
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}
