// Package notify sends alerts (backend down/up, certificate expiry, bans, Caddy crashes)
// to webhooks, ntfy, Discord and email.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Event is one notification.
type Event struct {
	Kind    string    `json:"kind"`
	Title   string    `json:"title"`
	Message string    `json:"message"`
	Key     string    `json:"key"` // dedup key (kind + host / cert); empty = Kind
	Time    time.Time `json:"time"`
}

// Sent is a record of a delivered (or failed) notification.
type Sent struct {
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"`
	Title   string    `json:"title"`
	Channel string    `json:"channel"`
	Error   string    `json:"error,omitempty"`
}

// Notifier delivers events according to the current settings.
type Notifier struct {
	settings func() models.NotifySettings
	client   *http.Client

	mu     sync.Mutex
	last   map[string]time.Time
	recent []Sent
}

// New creates a notifier; settings is called for every event so changes apply at once.
func New(settings func() models.NotifySettings) *Notifier {
	return &Notifier{settings: settings, client: &http.Client{Timeout: 15 * time.Second}, last: map[string]time.Time{}}
}

// Recent returns the latest deliveries, newest first.
func (n *Notifier) Recent() []Sent {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Sent, len(n.recent))
	for i := range n.recent {
		out[i] = n.recent[len(n.recent)-1-i]
	}
	return out
}

func (n *Notifier) record(s Sent) {
	n.mu.Lock()
	n.recent = append(n.recent, s)
	if len(n.recent) > 50 {
		n.recent = n.recent[len(n.recent)-50:]
	}
	n.mu.Unlock()
}

// Notify sends ev to every enabled channel that wants it, unless the event kind is
// switched off or the same key was sent within the repeat window. It does not block.
func (n *Notifier) Notify(ev Event) {
	s := n.settings().Normalized()
	if !s.Events[ev.Kind] {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	key := ev.Key
	if key == "" {
		key = ev.Kind
	}
	n.mu.Lock()
	if t, ok := n.last[key]; ok && s.RepeatSeconds > 0 && ev.Time.Sub(t) < time.Duration(s.RepeatSeconds)*time.Second {
		n.mu.Unlock()
		return
	}
	n.last[key] = ev.Time
	n.mu.Unlock()
	for _, c := range s.Channels {
		if !c.Enabled || !wants(c, ev.Kind) {
			continue
		}
		go func(c models.NotifyChannel) {
			err := n.Send(context.Background(), c, ev)
			rec := Sent{Time: time.Now(), Kind: ev.Kind, Title: ev.Title, Channel: c.Name}
			if err != nil {
				rec.Error = err.Error()
				log.Printf("notify %s: %v", c.Name, err)
			}
			n.record(rec)
		}(c)
	}
}

// Forget clears the repeat window for key, so the next event with it is sent.
func (n *Notifier) Forget(key string) {
	n.mu.Lock()
	delete(n.last, key)
	n.mu.Unlock()
}

func wants(c models.NotifyChannel, kind string) bool {
	if len(c.Events) == 0 {
		return true
	}
	for _, k := range c.Events {
		if k == kind {
			return true
		}
	}
	return false
}

// Send delivers ev to one channel synchronously.
func (n *Notifier) Send(ctx context.Context, c models.NotifyChannel, ev Event) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	switch c.Type {
	case "webhook":
		body, _ := json.Marshal(map[string]interface{}{"kind": ev.Kind, "title": ev.Title, "message": ev.Message,
			"time": ev.Time.UTC().Format(time.RFC3339), "source": "cmddy"})
		return n.post(ctx, c.URL, "application/json", body, func(r *http.Request) {
			if c.Token != "" {
				r.Header.Set("Authorization", c.Token)
			}
		})
	case "discord":
		color := 0x338ced
		switch {
		case strings.HasSuffix(ev.Kind, "_down"), ev.Kind == models.NotifyCaddyCrash, ev.Kind == models.NotifyApplyFailed:
			color = 0xdc3c3d
		case strings.HasSuffix(ev.Kind, "_up"):
			color = 0x0aac23
		case ev.Kind == models.NotifyCertExpiry, ev.Kind == models.NotifyNewBan:
			color = 0xf18a59
		}
		body, _ := json.Marshal(map[string]interface{}{"username": "CMDdy", "embeds": []map[string]interface{}{{
			"title": ev.Title, "description": ev.Message, "color": color, "timestamp": ev.Time.UTC().Format(time.RFC3339)}}})
		return n.post(ctx, c.URL, "application/json", body, nil)
	case "ntfy":
		prio := "default"
		tags := "information_source"
		switch {
		case strings.HasSuffix(ev.Kind, "_down"), ev.Kind == models.NotifyCaddyCrash:
			prio, tags = "high", "rotating_light"
		case strings.HasSuffix(ev.Kind, "_up"):
			tags = "white_check_mark"
		case ev.Kind == models.NotifyCertExpiry:
			tags = "warning"
		case ev.Kind == models.NotifyNewBan:
			prio, tags = "low", "no_entry"
		}
		return n.post(ctx, c.URL, "text/plain; charset=utf-8", []byte(ev.Message), func(r *http.Request) {
			r.Header.Set("Title", headerSafe(ev.Title))
			r.Header.Set("Priority", prio)
			r.Header.Set("Tags", tags)
			if c.Token != "" {
				if strings.Contains(c.Token, " ") {
					r.Header.Set("Authorization", c.Token)
				} else {
					r.Header.Set("Authorization", "Bearer "+c.Token)
				}
			}
		})
	case "email":
		return sendMail(ctx, c, ev)
	}
	return fmt.Errorf("unknown channel type %q", c.Type)
}

func headerSafe(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	// ntfy accepts UTF-8 titles, but Go's header writer is fine with them too.
	return s
}

func (n *Notifier) post(ctx context.Context, url, ctype string, body []byte, mod func(*http.Request)) error {
	if url == "" {
		return fmt.Errorf("no URL set")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	if mod != nil {
		mod(req)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

func sendMail(ctx context.Context, c models.NotifyChannel, ev Event) error {
	if c.SMTPHost == "" || c.From == "" || c.To == "" {
		return fmt.Errorf("SMTP server, from and to addresses are required")
	}
	var to []string
	for _, a := range strings.Split(c.To, ",") {
		if a = strings.TrimSpace(a); a != "" {
			to = append(to, a)
		}
	}
	addr := net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort))
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	tlsCfg := &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
	if c.Security == "tls" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, tlsCfg)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, c.SMTPHost)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.Security == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return fmt.Errorf("server does not offer STARTTLS")
		}
		if err := cl.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if c.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.SMTPHost)); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return err
	}
	for _, a := range to {
		if err := cl.Rcpt(a); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	msg := "From: " + c.From + "\r\nTo: " + strings.Join(to, ", ") + "\r\nSubject: " + headerSafe(ev.Title) +
		"\r\nDate: " + ev.Time.Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		strings.ReplaceAll(ev.Message, "\n", "\r\n") + "\r\n\r\n-- \r\nCMDdy\r\n"
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}
