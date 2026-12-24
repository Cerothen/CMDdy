package opnsense

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if w, err := Load(cfg); w != nil || err != nil {
		t.Fatalf("no file: %v %v", w, err)
	}
	put := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(`{"http_port":80,"https_port":443,"gui":{"scheme":"https","port":7443,
		"addresses":["192.168.1.1","fd00::1"],"networks":["192.168.1.1/24","fd00::1/64"]}}`)
	w, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if w.GUI.Port != 7443 || w.GUI.Addresses[1].String() != "fd00::1" || w.GUI.Networks[0].String() != "192.168.1.0/24" {
		t.Fatalf("got %+v", w)
	}
	for name, s := range map[string]string{
		"not JSON":       `{`,
		"no ports":       `{"gui":{"scheme":"https","port":7443}}`,
		"same port":      `{"http_port":80,"https_port":443,"gui":{"scheme":"https","port":443}}`,
		"scheme":         `{"http_port":80,"https_port":443,"gui":{"scheme":"ftp","port":7443}}`,
		"loopback":       `{"http_port":80,"https_port":443,"gui":{"scheme":"https","port":7443,"addresses":["127.0.0.1"]}}`,
		"everyone":       `{"http_port":80,"https_port":443,"gui":{"scheme":"https","port":7443,"networks":["0.0.0.0/0"]}}`,
		"not an address": `{"http_port":80,"https_port":443,"gui":{"scheme":"https","port":7443,"addresses":["x {"]}}`,
	} {
		put(s)
		if w, err := Load(cfg); err == nil {
			t.Errorf("%s: accepted %+v", name, w)
		}
	}
}
