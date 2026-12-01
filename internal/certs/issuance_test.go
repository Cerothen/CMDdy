package certs

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIssuanceLogTracksErrorsAndSuccess(t *testing.T) {
	l := NewIssuanceLog()
	l.HandleLogLine(`{"level":"info","ts":1700000000.5,"logger":"tls.obtain","msg":"obtaining certificate","identifier":"Example.com"}`)
	l.HandleLogLine(`{"level":"error","ts":1700000010,"logger":"tls.issuance.acme.acme_client","msg":"challenge failed","identifier":"example.com","challenge_type":"http-01","problem":{"type":"urn:ietf:params:acme:error:connection","detail":"203.0.113.9: Fetching http://example.com/.well-known/acme-challenge/abcdefghijklmnopqrstuvwxyz0123456789: Timeout during connect (likely firewall problem)"}}`)
	st, ok := l.Lookup("example.com")
	if !ok || !st.Failing() {
		t.Fatalf("want a failing state, got %+v", st)
	}
	if st.LastAttempt.Unix() != 1700000000 || !strings.Contains(st.LastError, "Timeout during connect") {
		t.Errorf("unexpected state %+v", st)
	}
	l.HandleLogLine(`{"level":"info","ts":1700000100,"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"example.com","issuer":"acme-v02.api.letsencrypt.org-directory"}`)
	if st, _ := l.Lookup("example.com"); st.Failing() {
		t.Errorf("success did not clear the error: %+v", st)
	}
}

func TestIssuanceLogNameFromErrorAndWildcard(t *testing.T) {
	l := NewIssuanceLog()
	l.HandleLogLine(`2024/01/01 00:00:00 {"level":"error","ts":1700000000,"logger":"tls.obtain","msg":"will retry","error":"[*.example.org] Obtain: [*.example.org] solving challenges: presenting for challenge: adding temporary record: 403 Forbidden","attempt":1}`)
	st, ok := l.Lookup("app.example.org")
	if !ok || !strings.Contains(st.LastError, "403 Forbidden") {
		t.Fatalf("wildcard error not found for a subdomain: %+v", st)
	}
	// Lines from other loggers, or without a name, are ignored.
	l.HandleLogLine(`{"level":"error","logger":"http.log.access","msg":"handled request","identifier":"x.test"}`)
	l.HandleLogLine(`{"level":"error","logger":"tls","msg":"no name here"}`)
	l.HandleLogLine(`not json {`)
	if _, ok := l.Lookup("x.test"); ok {
		t.Error("access log line was taken as an issuance error")
	}
}

func TestIssuanceLogIsBounded(t *testing.T) {
	l := NewIssuanceLog()
	base := time.Unix(1700000000, 0)
	l.now = func() time.Time { return base }
	for i := 0; i < maxIssuanceNames+50; i++ {
		l.HandleLogLine(`{"level":"info","logger":"tls.obtain","msg":"obtaining certificate","identifier":"h` + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + `.` + strconv.Itoa(i) + `.test"}`)
	}
	if n := len(l.byName); n > maxIssuanceNames {
		t.Fatalf("log holds %d names, limit %d", n, maxIssuanceNames)
	}
}

func TestSanitizeIssuanceError(t *testing.T) {
	secret := "cf-SECRET-token/with+chars"
	in := "presenting: API error for token " + secret + " (" + strings.ReplaceAll(strings.ReplaceAll(secret, "/", "%2F"), "+", "%2B") + ") at " +
		"https://acme-v02.api.letsencrypt.org/acme/order/123456/789?key=abc, account admin@example.com, id " +
		strings.Repeat("Z", 40) + "\nnext line\x07"
	out := SanitizeIssuanceError(in, []string{secret, "ab"})
	for _, bad := range []string{secret, "%2F", "/acme/order", "?key", "admin@example.com", strings.Repeat("Z", 40), "\n", "\x07"} {
		if strings.Contains(out, bad) {
			t.Errorf("sanitized text still has %q: %s", bad, out)
		}
	}
	if !strings.Contains(out, "https://acme-v02.api.letsencrypt.org") {
		t.Errorf("URL host was removed: %s", out)
	}
	if long := SanitizeIssuanceError(strings.Repeat("word ", 200), nil); len([]rune(long)) > 300 {
		t.Errorf("not cut to 300 characters: %d", len([]rune(long)))
	}
}
