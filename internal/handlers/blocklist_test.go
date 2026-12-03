package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/plugins"
)

func blocklistServer(t *testing.T) (*Handler, http.Handler, *http.Cookie) {
	t.Helper()
	tmp := t.TempDir()
	db, err := database.New(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	h := New(db, auth.New(db, "admin", string(hash)), caddy.NewSupervisor("caddy", "http://localhost:2019", tmp, db),
		caddy.NewMetricsCollector("http://localhost:2019"), caddyfile.New(db, tmp, "http://localhost:2019"),
		plugins.New(db, "go", "xcaddy", "caddy", tmp), audit.New(db))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"admin","password":"secret123"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	return h, mux, rec.Result().Cookies()[0]
}

func TestAccessListURLSources(t *testing.T) {
	var fail atomic.Bool
	var hits atomic.Int32
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("# test list\n203.0.113.0/24\n198.51.100.7\n"))
	}))
	defer src.Close()
	h, mux, c := blocklistServer(t)
	u := src.URL + "/level1.netset"

	// Invalid URLs are refused.
	if code, b := call20(t, mux, c, "POST", "/api/access-lists", `{"name":"bad","rules":[{"action":"deny","type":"url","value":"file:///etc/passwd"}]}`); code != http.StatusBadRequest {
		t.Fatalf("file URL accepted: %d %s", code, b)
	}

	// Creating a list downloads a new URL straight away.
	code, b := call20(t, mux, c, "POST", "/api/access-lists", fmt.Sprintf(`{"name":"Blocklist","default_action":"allow","rules":[{"action":"deny","type":"url","value":%q,"refresh_hours":12}]}`, u))
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, b)
	}
	var saved struct {
		ID      int64 `json:"id"`
		Sources []struct {
			URL       string `json:"url"`
			Entries   int    `json:"entries"`
			Cached    bool   `json:"cached"`
			LastError string `json:"last_error"`
		} `json:"sources"`
		Warnings []string `json:"warnings"`
		Rules    []struct {
			RefreshHours int `json:"refresh_hours"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.ID == 0 || len(saved.Sources) != 1 || !saved.Sources[0].Cached || saved.Sources[0].Entries != 2 || len(saved.Warnings) != 0 || saved.Rules[0].RefreshHours != 12 {
		t.Fatalf("create response: %s", b)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected one download, got %d", hits.Load())
	}

	// Saving again does not download a cached list.
	if code, b := call20(t, mux, c, "PUT", fmt.Sprintf("/api/access-lists/%d", saved.ID), fmt.Sprintf(`{"name":"Blocklist 2","rules":[{"action":"deny","type":"url","value":%q}]}`, u)); code != http.StatusOK {
		t.Fatalf("update: %d %s", code, b)
	}
	if hits.Load() != 1 {
		t.Fatalf("update downloaded again: %d", hits.Load())
	}

	// A failed refresh keeps the previous copy and reports the error.
	fail.Store(true)
	code, b = call20(t, mux, c, "POST", fmt.Sprintf("/api/access-lists/%d/refresh", saved.ID), "")
	if code != http.StatusOK {
		t.Fatalf("refresh: %d %s", code, b)
	}
	saved.Sources = nil
	_ = json.Unmarshal(b, &saved)
	if len(saved.Sources) != 1 || !saved.Sources[0].Cached || saved.Sources[0].Entries != 2 || saved.Sources[0].LastError == "" {
		t.Fatalf("after failed refresh: %s", b)
	}
	// The list view carries the source status.
	_, b = call20(t, mux, c, "GET", "/api/access-lists", "")
	var lists []struct {
		Sources []struct{ Entries int } `json:"sources"`
	}
	if err := json.Unmarshal(b, &lists); err != nil || len(lists) != 1 || len(lists[0].Sources) != 1 || lists[0].Sources[0].Entries != 2 {
		t.Fatalf("list: %s", b)
	}

	// The background refresher only downloads lists that are due.
	fail.Store(false)
	before := hits.Load()
	if n := h.refreshDueBlocklists(context.Background(), time.Now()); n != 0 {
		t.Fatalf("refreshed %d lists that were not due", n)
	}
	if n := h.refreshDueBlocklists(context.Background(), time.Now().Add(25*time.Hour)); n != 1 || hits.Load() != before+1 {
		t.Fatalf("due refresh: n=%d hits=%d", n, hits.Load())
	}

	// A new URL that can't be downloaded is saved with a warning.
	code, b = call20(t, mux, c, "POST", "/api/access-lists", `{"name":"Unreachable","rules":[{"action":"deny","type":"url","value":"http://127.0.0.1:1/x.txt"}]}`)
	if code != http.StatusCreated || !bytes.Contains(b, []byte(`"warnings"`)) {
		t.Fatalf("unreachable: %d %s", code, b)
	}
}
