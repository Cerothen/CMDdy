package models

import "testing"

func TestIsFillerPath(t *testing.T) {
	for _, p := range []string{"/favicon.ico", "/manifest.json?x=1", "/apple-touch-icon.png", "/robots.txt"} {
		if !IsFillerPath(p) {
			t.Errorf("%s should be a filler request", p)
		}
	}
	for _, p := range []string{"/api/login", "/index.html", "/app.js"} {
		if IsFillerPath(p) {
			t.Errorf("%s should not be a filler request", p)
		}
	}
}
