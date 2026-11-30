package handlers

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestExpiryThreshold(t *testing.T) {
	now := time.Now()
	c90 := &x509.Certificate{NotBefore: now.Add(-60 * 24 * time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)}
	if got := expiryThreshold(c90, 14); got != 14*24*time.Hour {
		t.Fatalf("90-day cert: %v", got)
	}
	c6 := &x509.Certificate{NotBefore: now, NotAfter: now.Add(160 * time.Hour)}
	if got := expiryThreshold(c6, 14); got != 32*time.Hour {
		t.Fatalf("6-day cert: %v", got)
	}
	// Caddy renews a 6-day certificate with about 53 hours left: no warning then.
	if 53*time.Hour <= expiryThreshold(c6, 14) {
		t.Fatal("would warn before Caddy renews")
	}
	c12h := &x509.Certificate{NotBefore: now, NotAfter: now.Add(12 * time.Hour)}
	if got := expiryThreshold(c12h, 14); got != 2*time.Hour+24*time.Minute {
		t.Fatalf("12-hour cert: %v", got)
	}
}
