package waflog

import (
	"strconv"
	"testing"
	"time"
)

func TestSuggestPath(t *testing.T) {
	cases := map[string]string{
		"":                 "/",
		"/":                "/",
		"/search":          "/search",
		"/api/items/12345": "/api/items/",
		"/api/items/3f2a9c1e-77aa-4b4b-9c1e-0123456789ab": "/api/items/",
		"/blog/hello-world": "/blog/hello-world",
		"/1234":             "/1234",
	}
	for in, want := range cases {
		if got := SuggestPath(in); got != want {
			t.Errorf("SuggestPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCategory(t *testing.T) {
	if got := Category("@owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf"); got != "Cross-site scripting (XSS)" {
		t.Errorf("got %q", got)
	}
	if got := Category("custom.conf"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestLogKeepsRecentEventsAndParsesQuotes(t *testing.T) {
	l := New(3, 9999, "CMDdy host ")
	for i := 0; i < 5; i++ {
		l.Add(`[client "198.51.100.1"] Coraza: Warning. XSS [file "@owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf"] [id "941100"] [msg "XSS Attack Detected via libinjection"] [data "Matched Data: XSS data found within REQUEST_COOKIES:pref: <a \"b\">"] [uri "/x"] [unique_id "u`+strconv.Itoa(i)+`"]`, time.Unix(int64(i), 0))
	}
	ev := l.List(Filter{}, nil)
	if len(ev) != 3 || ev[0].UniqueID != "u4" || ev[2].UniqueID != "u2" {
		t.Fatalf("unexpected events %+v", ev)
	}
	if ev[0].Rules[0].Variable != "REQUEST_COOKIES:pref" || ev[0].Blocked {
		t.Errorf("unexpected rule %+v", ev[0].Rules[0])
	}
	if got := l.List(Filter{Blocked: true}, nil); len(got) != 0 {
		t.Errorf("blocked filter: %d", len(got))
	}
	if got := l.List(Filter{}, func(int64) bool { return false }); len(got) != 0 {
		t.Errorf("visibility filter: %d", len(got))
	}
	// Lines without a request id, or from other loggers, are ignored.
	l.Add(`[client "1.2.3.4"] Coraza: Warning. no id [id "1"]`, time.Now())
	l.HandleLogLine(`{"logger":"http.log.access","msg":"[unique_id \"zzz\"]"}`)
	if _, ok := l.Get("zzz"); ok {
		t.Error("access log line became an event")
	}
}
