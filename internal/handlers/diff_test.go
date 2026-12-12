package handlers

import (
	"reflect"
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
