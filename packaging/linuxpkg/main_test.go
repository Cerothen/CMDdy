package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFillScript(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in")
	if err := os.WriteFile(src, []byte("match='@OPENWRT_MATCH@' # @OPENWRT_ARCH@ $1"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	dst, err := fillScript(src, out, "armv7")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dst)
	if got := string(b); got != "match='arm_cortex-a*' # armv7 $1" {
		t.Errorf("filled script = %q", got)
	}
	if p, err := fillScript("", out, "armv7"); p != "" || err != nil {
		t.Errorf("empty path = %q, %v", p, err)
	}
}

func TestRunRejectsBadOpenWrtTarget(t *testing.T) {
	if err := run(".", "x", "", "1", "ipk", "sparc", "dist"); err == nil || !strings.Contains(err.Error(), "aarch64") {
		t.Errorf("unknown CPU: %v", err)
	}
	if err := run(".", "x", "", "1", "rpm", "aarch64", "dist"); err == nil {
		t.Error("rpm with -openwrt must fail")
	}
}

// Every CPU family's pattern must match a real DISTRIB_ARCH of that family and no other.
func TestOpenWrtPatterns(t *testing.T) {
	want := map[string]string{"aarch64": "aarch64_cortex-a53", "armv7": "arm_cortex-a7_neon-vfpv4", "x86_64": "x86_64"}
	for cpu, arch := range want {
		for other, pat := range openwrtCPUs {
			ok, err := filepath.Match(pat, arch)
			if err != nil {
				t.Fatal(err)
			}
			if ok != (cpu == other) {
				t.Errorf("pattern %q (%s) on %s = %v", pat, other, arch, ok)
			}
		}
	}
	// MIPS routers get no package (modernc.org/sqlite doesn't support MIPS).
	for _, arch := range []string{"mips_24kc", "mipsel_24kc"} {
		for cpu, pat := range openwrtCPUs {
			if ok, _ := filepath.Match(pat, arch); ok {
				t.Errorf("pattern %q (%s) matches %s", pat, cpu, arch)
			}
		}
	}
}
