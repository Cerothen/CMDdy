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

func TestChannelsAndRepeat(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.URL.Path] = append(got[r.URL.Path], r.Header.Get("Title")+"|"+r.Header.Get("Authorization")+"|"+string(b))
		mu.Unlock()
		w.WriteHeader(204)
	}))
	defer srv.Close()
	s := models.DefaultNotifySettings()
	s.Channels = []models.NotifyChannel{
		{ID: "1", Name: "hook", Type: "webhook", Enabled: true, URL: srv.URL + "/hook"},
		{ID: "2", Name: "ntfy", Type: "ntfy", Enabled: true, URL: srv.URL + "/topic", Token: "tk"},
		{ID: "3", Name: "discord", Type: "discord", Enabled: true, URL: srv.URL + "/discord", Events: []string{models.NotifyCaddyCrash}},
		{ID: "4", Name: "off", Type: "webhook", Enabled: false, URL: srv.URL + "/off"},
	}
	n := New(func() models.NotifySettings { return s })
	ev := Event{Kind: models.NotifyBackendDown, Key: "down:1", Title: "Backend for emby is down", Message: "timeout"}
	n.Notify(ev)
	n.Notify(ev)                                                // repeat within the window: dropped
	n.Notify(Event{Kind: models.NotifyApplyFailed, Title: "x"}) // kind off by default
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(got["/hook"]) > 0 && len(got["/topic"]) > 0
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	if len(got["/hook"]) != 1 || !strings.Contains(got["/hook"][0], `"kind":"backend_down"`) {
		t.Fatalf("webhook: %v", got["/hook"])
	}
	if len(got["/topic"]) != 1 || !strings.HasPrefix(got["/topic"][0], "Backend for emby is down|Bearer tk|timeout") {
		t.Fatalf("ntfy: %v", got["/topic"])
	}
	if len(got["/discord"]) != 0 || len(got["/off"]) != 0 {
		t.Fatalf("filtered channels got messages: %v", got)
	}
	mu.Unlock()
	if err := n.Send(context.Background(), s.Channels[2], Event{Kind: "test", Title: "t", Message: "m"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got["/discord"]) != 1 || !strings.Contains(got["/discord"][0], `"embeds"`) {
		t.Fatalf("discord: %v", got["/discord"])
	}
}
