package handlers

import (
	"reflect"
	"strings"
	"testing"
)

// An edited line is paired with its replacement and only the changed words are marked.
func TestDiffWordMarks(t *testing.T) {
	a := "site {\n\timport cmddy_geoip @cmddy_geoblock db deny_countries CN\n}\n"
	b := "site {\n\timport cmddy_geoip @cmddy_geoblock db deny_countries RU\n}\n"
	d := diffLines(a, b, 1)
	var del, add *DiffLine
	for i := range d.Lines {
		switch d.Lines[i].Op {
		case "-":
			del = &d.Lines[i]
		case "+":
			add = &d.Lines[i]
		}
	}
	if del == nil || add == nil {
		t.Fatalf("no edited line: %+v", d.Lines)
	}
	if want := [][2]int{{54, 56}}; !reflect.DeepEqual(del.Marks, want) || !reflect.DeepEqual(add.Marks, want) {
		t.Errorf("marks: removed %v added %v, want %v", del.Marks, add.Marks, want)
	}
}

func TestLineMarks(t *testing.T) {
	// Code points, not bytes.
	if am, bm := lineMarks("héllo wörld", "héllo wörlds"); am != nil || !reflect.DeepEqual(bm, [][2]int{{11, 12}}) {
		t.Errorf("unicode: %v %v", am, bm)
	}
	// Lines with little in common are left whole.
	if am, bm := lineMarks("respond 403", "reverse_proxy app:8080"); am != nil || bm != nil {
		t.Errorf("unrelated lines marked: %v %v", am, bm)
	}
	// Lines without a partner (pure additions) get no marks.
	for _, l := range diffLines("a\n", "a\nb\n", 0).Lines {
		if l.Marks != nil {
			t.Errorf("unpaired line marked: %+v", l)
		}
	}
}

// Each diff line carries the id of the host whose section holds it.
func TestDiffLineHosts(t *testing.T) {
	bar := "# " + strings.Repeat("=", 60)
	a := "{\n\tadmin off\n}\n" + bar + "\n# Host: one (id 3, type http)\n" + bar + "\none.example {\n\trespond 200\n}\n" +
		bar + "\n# Host: two (id 9, type http)\n" + bar + "\ntwo.example {\n\trespond 200\n}\n"
	b := strings.Replace(strings.Replace(a, "admin off", "admin localhost:2019", 1), "two.example {\n\trespond 200", "two.example {\n\trespond 204", 1)
	b = strings.Replace(b, "one.example {\n\trespond 200", "one.example {\n\trespond 201", 1)
	d := diffLines(a, b, 0)
	got := map[string]int64{}
	for _, l := range d.Lines {
		if l.Op == "+" {
			got[strings.TrimSpace(l.Text)] = l.Host
		}
	}
	want := map[string]int64{"admin localhost:2019": 0, "respond 201": 3, "respond 204": 9}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hosts of added lines = %v, want %v", got, want)
	}
	full := diffLines(a, b, 100)
	for i, l := range full.Lines {
		if strings.HasPrefix(l.Text, "# Host: two") && full.Lines[i-1].Host != 9 {
			t.Errorf("bar above host two tagged %d, want 9", full.Lines[i-1].Host)
		}
	}
}
