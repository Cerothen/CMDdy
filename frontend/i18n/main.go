// Command i18n turns frontend/i18n/translations.psv into the dictionaries the web UI
// loads (frontend/static/i18n/<code>.json). Run it from the source folder:
//
//	go run ./frontend/i18n
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

var langs = []string{"fr", "de", "it", "es", "zh", "ja", "ko", "ru", "pl", "nl", "hi"}

func main() {
	f, err := os.Open("frontend/i18n/translations.psv")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	dicts := make([]map[string]string, len(langs))
	for i := range dicts {
		dicts[i] = map[string]string{}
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
			fmt.Fprintf(os.Stderr, "line %d: %d columns, want %d\n", n, len(cols), len(langs)+1)
			os.Exit(1)
		}
		for i := range langs {
			if cols[i+1] != cols[0] && cols[i+1] != "" {
				dicts[i][cols[0]] = cols[i+1]
			}
		}
	}
	for i, l := range langs {
		b, _ := json.MarshalIndent(dicts[i], "", "")
		if err := os.WriteFile("frontend/static/i18n/"+l+".json", append(b, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("%s: %d strings\n", l, len(dicts[i]))
	}
}
