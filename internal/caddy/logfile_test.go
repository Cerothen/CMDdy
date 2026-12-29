package caddy

import (
	"os"
	"strings"
	"testing"

	"github.com/Cerothen/CMDdy/internal/logfile"
	"github.com/Cerothen/CMDdy/internal/testlog"
)

const (
	accessLine = `{"level":"info","ts":1798462800.5,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"10.0.0.1","client_ip":"203.0.113.5","proto":"HTTP/2.0","method":"GET","host":"a.example.com","uri":"/x?y=1","headers":{"User-Agent":["curl/8"]}},"duration":0.0125,"size":42,"status":404}`
	appLine    = `{"level":"error","ts":1798462800.6,"logger":"tls.obtain","msg":"will retry","error":"\"logger\":\"http.log.access\""}`
)

func logged(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// Caddy's messages and requests go to their own files, each only while it is on.
func TestCaddyLogFiles(t *testing.T) {
	dir := t.TempDir()
	s := NewSupervisor("caddy", "localhost:2019", dir, nil)
	defer s.SetLogFormats(logfile.Off, logfile.Off)
	add := func() {
		s.logBuffer.Add("stderr", accessLine)
		s.logBuffer.Add("stderr", appLine)
		s.logBuffer.Add("stderr", "[supervisor] caddy exited: 1")
	}
	add()
	for _, p := range []string{logfile.CaddyPath(dir), logfile.AccessPath(dir)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s written while off: %v", p, err)
		}
	}

	// JSON: Caddy's lines byte for byte, which CrowdSec's parser needs.
	s.SetLogFormats(logfile.Off, logfile.JSON)
	add()
	if got := logged(t, logfile.AccessPath(dir)); len(got) != 1 || got[0] != accessLine {
		t.Fatalf("access %q", got)
	}
	if _, err := os.Stat(logfile.CaddyPath(dir)); !os.IsNotExist(err) {
		t.Fatal("application log written while off")
	}
	s.SetLogFormats(logfile.JSON, logfile.Off)
	add()
	if got := logged(t, logfile.CaddyPath(dir)); len(got) != 2 || got[0] != appLine || !strings.Contains(got[1], `"logger":"supervisor","msg":"caddy exited: 1"`) {
		t.Fatalf("app %q", got)
	}
	if got := logged(t, logfile.AccessPath(dir)); len(got) != 1 {
		t.Fatalf("access log written while off: %q", got)
	}

	s.SetLogFormats(logfile.Standard, logfile.Standard)
	testlog.WaitCompressed(t, logfile.CaddyPath(dir))
	testlog.WaitCompressed(t, logfile.AccessPath(dir))
	add()
	if got := logged(t, logfile.AccessPath(dir)); len(got) != 1 || !strings.HasSuffix(got[0], ` INFO 203.0.113.5 GET a.example.com/x?y=1 HTTP/2.0 404 42B 12.5ms "curl/8"`) {
		t.Fatalf("access text %q", got)
	}
	if got := logged(t, logfile.CaddyPath(dir)); len(got) != 2 || !strings.Contains(got[0], ` ERROR tls.obtain: will retry {"error":`) || !strings.HasSuffix(got[1], " WARN supervisor: caddy exited: 1") {
		t.Fatalf("app text %q", got)
	}
}
