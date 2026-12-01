package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	ips, err := Parse(strings.NewReader("# FireHOL\n1.2.3.4\n10.0.0.0/8 ; comment\nnot-an-ip\n2001:db8::/32, 1.2.3.4\n;only comment\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ips, " "); got != "1.2.3.4 10.0.0.0/8 2001:db8::/32" {
		t.Fatalf("got %q", got)
	}
}

func TestValidURL(t *testing.T) {
	for _, u := range []string{"https://iplists.firehol.org/files/firehol_level1.netset", "http://example.com/x.txt"} {
		if err := ValidURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"file:///etc/passwd", "ftp://x/y", "https://", "notaurl", "https://a/b c", "https://a/{x}"} {
		if ValidURL(u) == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

// A refresh replaces the cached copy only when the new download works and has addresses.
func TestRefreshKeepsPreviousCopyOnFailure(t *testing.T) {
	var mode atomic.Value
	mode.Store("ok")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case "ok":
			_, _ = w.Write([]byte("# list\n203.0.113.0/24\n198.51.100.7\n"))
		case "ok2":
			_, _ = w.Write([]byte("192.0.2.1\n"))
		case "empty":
			_, _ = w.Write([]byte("<html>maintenance</html>\n"))
		default:
			http.Error(w, "down", http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	c := New(dir)
	u := srv.URL + "/list.netset"
	ctx := context.Background()

	if !c.Due(u, time.Hour, time.Now()) {
		t.Fatal("a never-downloaded list must be due")
	}
	st, changed, err := c.Refresh(ctx, u)
	if err != nil || !changed || st.Entries != 2 || !st.Cached {
		t.Fatalf("first refresh: %+v changed=%v err=%v", st, changed, err)
	}
	file := FileFor(dir, u)
	first, _ := os.ReadFile(file)
	if !strings.Contains(string(first), "203.0.113.0/24") {
		t.Fatalf("cache: %q", first)
	}
	if c.Due(u, time.Hour, time.Now()) {
		t.Fatal("a fresh list must not be due")
	}
	if !c.Due(u, time.Hour, time.Now().Add(2*time.Hour)) {
		t.Fatal("an old list must be due")
	}

	// Same content: not changed, file untouched.
	if _, changed, err := c.Refresh(ctx, u); err != nil || changed {
		t.Fatalf("unchanged refresh: changed=%v err=%v", changed, err)
	}

	for _, m := range []string{"fail", "empty"} {
		mode.Store(m)
		st, changed, err := c.Refresh(ctx, u)
		if err == nil || changed {
			t.Fatalf("%s: expected an error and no change, got changed=%v err=%v", m, changed, err)
		}
		if st.LastError == "" || !st.Cached || st.Entries != 2 {
			t.Fatalf("%s: status %+v", m, st)
		}
		now, _ := os.ReadFile(file)
		if string(now) != string(first) {
			t.Fatalf("%s: cached copy changed to %q", m, now)
		}
	}
	if got := c.Get(u); got.LastError == "" || got.Entries != 2 {
		t.Fatalf("stored status: %+v", got)
	}

	mode.Store("ok2")
	st, changed, err = c.Refresh(ctx, u)
	if err != nil || !changed || st.Entries != 1 || st.LastError != "" {
		t.Fatalf("recovery: %+v changed=%v err=%v", st, changed, err)
	}
	now, _ := os.ReadFile(file)
	if !strings.Contains(string(now), "192.0.2.1") || strings.Contains(string(now), "203.0.113.0/24") {
		t.Fatalf("cache after recovery: %q", now)
	}
}

func TestFirstDownloadFailureRetriesLater(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 500) }))
	defer srv.Close()
	c := New(t.TempDir())
	u := srv.URL + "/x"
	if _, _, err := c.Refresh(context.Background(), u); err == nil {
		t.Fatal("expected error")
	}
	if c.Get(u).Cached {
		t.Fatal("failed first download must not create a cache file")
	}
	if c.Due(u, time.Hour, time.Now()) {
		t.Fatal("a failed first download is retried after 15 minutes, not straight away")
	}
	if !c.Due(u, time.Hour, time.Now().Add(16*time.Minute)) {
		t.Fatal("retry after 15 minutes")
	}
}

func TestTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		line := []byte("10.0.0.1 # padding padding padding padding padding padding padding padding\n")
		for n := 0; n < MaxBytes/len(line)+10; n++ {
			_, _ = w.Write(line)
		}
	}))
	defer srv.Close()
	c := New(t.TempDir())
	if _, _, err := c.Refresh(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("expected size error, got %v", err)
	}
}
