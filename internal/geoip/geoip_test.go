package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeMMDB() []byte {
	return append(bytes.Repeat([]byte{1}, 4096), []byte("\xab\xcd\xefMaxMind.com metadata")...)
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func TestDownloadDBIPFallsBackAMonth(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(gz(fakeMMDB()))
	}))
	defer srv.Close()
	DBIPURL = srv.URL + "/dbip-%s.mmdb.gz"
	dir := t.TempDir()
	res, err := Download(context.Background(), SourceDBIP, dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || res.Path != filepath.Join(dir, "dbip-country-lite.mmdb") {
		t.Fatalf("calls=%d res=%+v", calls, res)
	}
}

func TestDownloadMaxMindTarGzAndAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "123" || p != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("Your account ID or license key could not be authenticated.\n"))
			return
		}
		var tb bytes.Buffer
		tw := tar.NewWriter(&tb)
		data := fakeMMDB()
		_ = tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20261101/README.txt", Mode: 0o644, Size: 2})
		_, _ = tw.Write([]byte("hi"))
		_ = tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20261101/GeoLite2-Country.mmdb", Mode: 0o644, Size: int64(len(data))})
		_, _ = tw.Write(data)
		_ = tw.Close()
		_, _ = w.Write(gz(tb.Bytes()))
	}))
	defer srv.Close()
	MaxMindURL = srv.URL
	dir := t.TempDir()
	if _, err := Download(context.Background(), SourceMaxMind, dir, "123", "bad"); err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "could not be authenticated") {
		t.Fatalf("expected 401 error, got %v", err)
	}
	if _, err := Download(context.Background(), SourceMaxMind, dir, "123", "wrong-key-abcd"); err == nil ||
		!strings.Contains(err.Error(), `account ID "123"`) || !strings.Contains(err.Error(), `14-character key ending "abcd"`) || strings.Contains(err.Error(), "wrong-key") {
		t.Fatalf("401 error should name the account ID and key ending only, got %v", err)
	}
	res, err := Download(context.Background(), SourceMaxMind, dir, "123", "key")
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(res.Path); err != nil || st.Size() != int64(len(fakeMMDB())) {
		t.Fatalf("bad file: %v", err)
	}
}

func TestRejectsNonMMDB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(gz(bytes.Repeat([]byte("x"), 5000)))
	}))
	defer srv.Close()
	DBIPURL = srv.URL + "/%s"
	dir := t.TempDir()
	if _, err := Download(context.Background(), SourceDBIP, dir, "", ""); err == nil {
		t.Fatal("expected an error for a non-mmdb file")
	}
	if _, err := os.Stat(filepath.Join(dir, "dbip-country-lite.mmdb")); err == nil {
		t.Fatal("bad download should not be saved")
	}
}

func TestSourceOf(t *testing.T) {
	for path, want := range map[string]string{
		filepath.Join("data", "geoip", "dbip-country-lite.mmdb"): SourceDBIP,
		filepath.Join("geoip", "GeoLite2-Country.mmdb"):          SourceMaxMind,
		"/srv/custom/countries.mmdb":                             "",
		"":                                                       "",
	} {
		if got := SourceOf(path); got != want {
			t.Errorf("SourceOf(%q) = %q, want %q", path, got, want)
		}
	}
}
