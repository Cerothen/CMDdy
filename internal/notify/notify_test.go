package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

type memStore struct {
	mu       sync.Mutex
	channels []models.NotifyChannel
	history  []models.NotifyHistory
}

func (m *memStore) NotifyChannels() []models.NotifyChannel { return m.channels }

func (m *memStore) AddNotifyHistory(h models.NotifyHistory) error {
	m.mu.Lock()
	m.history = append(m.history, h)
	m.mu.Unlock()
	return nil
}

type recorder struct {
	mu  sync.Mutex
	got map[string][]string
	srv *httptest.Server
}

func newRecorder(t *testing.T) *recorder {
	r := &recorder{got: map[string][]string{}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.got[req.URL.Path] = append(r.got[req.URL.Path], req.Method+"|"+req.Header.Get("Title")+"|"+req.Header.Get("Authorization")+"|"+
			req.Header.Get("X-Test")+"|"+req.URL.RawQuery+"|"+string(b))
		r.mu.Unlock()
		w.WriteHeader(204)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *recorder) wait(paths ...string) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		done := true
		for _, p := range paths {
			done = done && len(r.got[p]) > 0
		}
		r.mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
}

func ch(id, provider string, cfg map[string]string, events ...string) models.NotifyChannel {
	w := models.DefaultNotifyWhen()
	if len(events) > 0 {
		w.Events = events
	}
	return models.NotifyChannel{ID: id, Name: id, Provider: provider, Enabled: true, Config: cfg, When: w}
}

func TestChannelsAndRepeat(t *testing.T) {
	rec := newRecorder(t)
	st := &memStore{channels: []models.NotifyChannel{
		ch("hook", "webhook", map[string]string{"url": rec.srv.URL + "/hook"}),
		ch("ntfy", "ntfy", map[string]string{"url": rec.srv.URL + "/topic", "token": "tk"}),
		ch("discord", "discord_webhook", map[string]string{"url": rec.srv.URL + "/discord"}, models.NotifyCaddyCrash),
		func() models.NotifyChannel {
			c := ch("off", "webhook", map[string]string{"url": rec.srv.URL + "/off"})
			c.Enabled = false
			return c
		}(),
	}}
	n := New(st)
	ev := Event{Kind: models.NotifyBackendDown, Key: "down:1", Title: "Backend for emby is down", Message: "timeout"}
	n.Notify(ev)
	n.Notify(ev)                                                // repeat within the window: dropped
	n.Notify(Event{Kind: models.NotifyApplyFailed, Title: "x"}) // kind off by default
	rec.wait("/hook", "/topic")
	rec.mu.Lock()
	if len(rec.got["/hook"]) != 1 || !strings.Contains(rec.got["/hook"][0], `"kind":"backend_down"`) {
		t.Fatalf("webhook: %v", rec.got["/hook"])
	}
	if len(rec.got["/topic"]) != 1 || !strings.HasPrefix(rec.got["/topic"][0], "POST|Backend for emby is down|Bearer tk|||timeout") {
		t.Fatalf("ntfy: %v", rec.got["/topic"])
	}
	if len(rec.got["/discord"]) != 0 || len(rec.got["/off"]) != 0 {
		t.Fatalf("filtered channels got messages: %v", rec.got)
	}
	rec.mu.Unlock()
	st.mu.Lock()
	if len(st.history) != 2 {
		t.Errorf("history: %+v", st.history)
	}
	st.mu.Unlock()
	n.Forget("down:1")
	n.Notify(ev) // forgotten: sent again
	if err := n.Send(context.Background(), st.channels[2], Event{Kind: "test", Title: "t", Message: "m"}); err != nil {
		t.Fatal(err)
	}
	rec.wait("/discord")
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.got["/discord"]) != 1 || !strings.Contains(rec.got["/discord"][0], `"embeds"`) {
		t.Fatalf("discord: %v", rec.got["/discord"])
	}
	if len(rec.got["/hook"]) != 2 {
		t.Fatalf("forget: %v", rec.got["/hook"])
	}
}

func TestRawRequest(t *testing.T) {
	rec := newRecorder(t)
	c := ch("raw", "raw", map[string]string{"url": rec.srv.URL + "/raw?t={title}", "method": "PUT", "content_type": "application/json",
		"headers": "X-Test: yes\nAuthorization: Key abc", "body": `{"t":"{title}","k":"{kind}"}`})
	if err := Validate(&c); err != nil {
		t.Fatal(err)
	}
	if err := New(&memStore{}).Send(context.Background(), c, Event{Kind: "test", Title: `say "hi" & go`}); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	want := `PUT||Key abc|yes|t=say+%22hi%22+%26+go|{"t":"say \"hi\" & go","k":"test"}`
	if len(rec.got["/raw"]) != 1 || rec.got["/raw"][0] != want {
		t.Fatalf("raw: %q", rec.got["/raw"])
	}
}

func TestPerChannelMatchAndDigest(t *testing.T) {
	rec := newRecorder(t)
	strict := ch("strict", "webhook", map[string]string{"url": rec.srv.URL + "/strict"}, models.NotifyErrorSpike, models.NotifyNewBan)
	strict.When.SpikeErrors = 100
	loose := ch("loose", "webhook", map[string]string{"url": rec.srv.URL + "/loose"}, models.NotifyErrorSpike, models.NotifyNewBan)
	loose.When.SpikeErrors = 5
	loose.When.BanDigestSeconds = 1
	st := &memStore{channels: []models.NotifyChannel{strict, loose}}
	n := New(st)
	n.Notify(Event{Kind: models.NotifyErrorSpike, Title: "spike", Match: func(w models.NotifyWhen) bool { return 20 >= w.SpikeErrors }})
	n.Notify(Event{Kind: models.NotifyNewBan, Digest: "1.2.3.4 banned"})
	n.Notify(Event{Kind: models.NotifyNewBan, Digest: "5.6.7.8 banned"})
	time.Sleep(1500 * time.Millisecond)
	rec.wait("/loose")
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.got["/strict"]) != 0 {
		t.Fatalf("strict channel got: %v", rec.got["/strict"])
	}
	if len(rec.got["/loose"]) != 2 || !strings.Contains(rec.got["/loose"][1], `2 new bans`) || !strings.Contains(rec.got["/loose"][1], `5.6.7.8 banned`) {
		t.Fatalf("loose channel got: %v", rec.got["/loose"])
	}
}

func TestValidateAndProviders(t *testing.T) {
	keys := map[string]bool{}
	for _, p := range Providers() {
		keys[p.Key] = true
		if p.build == nil || p.Label == "" || p.Group == "" {
			t.Errorf("provider %q incomplete", p.Key)
		}
	}
	for _, k := range []string{"webhook", "raw", "ntfy", "discord_webhook", "discord", "slack", "telegram", "msteams", "matrix",
		"email", "sendgrid", "twilio", "pushover", "pagerduty"} {
		if !keys[k] {
			t.Errorf("provider %q missing", k)
		}
	}
	c := models.NotifyChannel{Provider: "email", Config: map[string]string{"host": "smtp.example.com", "from": "a@example.com"}}
	if err := Validate(&c); err == nil || !strings.Contains(err.Error(), "To is required") {
		t.Fatalf("missing to: %v", err)
	}
	c.Config["to"] = "b@example.com"
	c.Config["junk"] = "x"
	if err := Validate(&c); err != nil {
		t.Fatal(err)
	}
	if c.Config["junk"] != "" || c.Config["security"] != "starttls" || c.Name != "Email (SMTP)" {
		t.Fatalf("validated: %+v", c)
	}
	c = models.NotifyChannel{Provider: "webhook", Config: map[string]string{"url": "ftp://x"}}
	if err := Validate(&c); err == nil {
		t.Fatal("ftp URL accepted")
	}
	if err := Validate(&models.NotifyChannel{Provider: "nope"}); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if got := splitList("a, b\n c,,\n"); strings.Join(got, "|") != "a|b|c" {
		t.Fatalf("splitList %q", got)
	}
}
