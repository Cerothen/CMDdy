package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The dictionaries in frontend/static/i18n must match translations.psv (run
// `go run ./frontend/i18n` after editing it).
func TestDictionariesInSync(t *testing.T) {
	f, err := os.Open("translations.psv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	want := make([]map[string]string, len(langs))
	for i := range want {
		want[i] = map[string]string{}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) != len(langs)+1 {
			t.Fatalf("line %d: %d columns, want %d", n, len(cols), len(langs)+1)
		}
		for i := range langs {
			if cols[i+1] != cols[0] && cols[i+1] != "" {
				want[i][cols[0]] = cols[i+1]
			}
		}
	}
	for i, l := range langs {
		b, err := os.ReadFile("../static/i18n/" + l + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]string
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("%s.json: %v", l, err)
		}
		if len(got) != len(want[i]) {
			t.Errorf("%s.json has %d strings, translations.psv has %d", l, len(got), len(want[i]))
		}
		for k, v := range want[i] {
			if got[k] != v {
				t.Errorf("%s.json[%q] = %q, want %q", l, k, got[k], v)
				break
			}
		}
		for k, v := range got {
			// Translations are inserted with textContent; markup in them would hint at innerHTML use.
			if strings.Contains(v, "<script") || strings.Contains(k, "<script") {
				t.Errorf("%s.json: script tag in %q", l, k)
			}
		}
	}
}
