package plugins

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The agent's settings hold private keys: they go into the build through files that are
// removed afterwards, never through the command line.
func TestConfigOverlay(t *testing.T) {
	tmp, src := t.TempDir(), t.TempDir()
	file, cleanup, err := configOverlay(tmp, src, "SECRET")
	if err != nil {
		t.Fatal(err)
	}
	var o struct{ Replace map[string]string }
	b, _ := os.ReadFile(file)
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(file+string(b), "SECRET") {
		t.Error("the settings are in the overlay list or its name")
	}
	code := o.Replace[filepath.Join(src, "cmd", "cmddy-port-agent", "embedded_config.go")]
	if b, _ := os.ReadFile(code); !strings.Contains(string(b), `embedded = "SECRET"`) {
		t.Errorf("generated source: %q", b)
	}
	cleanup()
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}
