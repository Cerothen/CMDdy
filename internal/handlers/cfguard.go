package handlers

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
)

// The Caddyfile guard keeps a copy of the last Caddyfile that CMDdy applied
// (".Caddyfile.applied" next to the Caddyfile). Before Caddy starts, restarts or reloads
// from disk, the Caddyfile is compared with that copy: if another program changed it, the
// changed file is kept aside as "Caddyfile.changed-<time>", the expected one is put back,
// and the change is recorded in the audit log (and sent as a notification).
// When nothing is pending, the Caddyfile is also rebuilt from the current settings, so Caddy
// always starts from what CMDdy would generate now.

var cfGuardMu sync.Mutex

func (h *Handler) appliedCopyPath() string {
	return filepath.Join(filepath.Dir(h.generator.CaddyfilePath()), ".Caddyfile.applied")
}

// recordApplied stores the copy of the Caddyfile that Caddy is expected to run.
func (h *Handler) recordApplied(content string) {
	if err := os.WriteFile(h.appliedCopyPath(), []byte(content), 0o600); err != nil {
		log.Printf("caddyfile guard: %v", err)
	}
}

// hasPendingChanges reports saved settings that have not been applied yet.
func (h *Handler) hasPendingChanges() bool {
	if gs, err := h.db.GetGlobalSettings(); err == nil && gs != nil && gs.PendingReload {
		return true
	}
	hosts, err := h.db.ListHosts()
	if err != nil {
		return true
	}
	for i := range hosts {
		if hosts[i].Pending {
			return true
		}
	}
	return false
}

// EnsureCaddyfile makes the Caddyfile on disk the expected one. It is the supervisor's
// pre-start hook, so it runs before every start, automatic restart and reload from disk.
func (h *Handler) EnsureCaddyfile() error {
	cfGuardMu.Lock()
	defer cfGuardMu.Unlock()
	path := h.generator.CaddyfilePath()
	disk, derr := os.ReadFile(path)
	applied, aerr := os.ReadFile(h.appliedCopyPath())

	if aerr != nil {
		// No record yet (first start after upgrading): build one now.
		if derr == nil && h.hasPendingChanges() {
			// Keep running what was there; unapplied edits stay unapplied.
			h.recordApplied(string(disk))
			return nil
		}
		content, err := h.generator.Render()
		if err != nil {
			if derr == nil {
				h.recordApplied(string(disk))
				return nil
			}
			return fmt.Errorf("generate Caddyfile: %w", err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return fmt.Errorf("write Caddyfile: %w", err)
		}
		h.recordApplied(content)
		return nil
	}

	if derr != nil || string(disk) != string(applied) {
		detail := "The Caddyfile was missing; the last applied version was put back."
		if derr == nil {
			aside := fmt.Sprintf("%s.changed-%s", path, time.Now().Format("20060102-150405"))
			_ = os.WriteFile(aside, disk, 0o600)
			detail = fmt.Sprintf("The Caddyfile was changed outside CMDdy. The changed file was kept as %s and the last applied version was put back.", filepath.Base(aside))
		}
		if err := os.WriteFile(path, applied, 0o600); err != nil {
			return fmt.Errorf("restore Caddyfile: %w", err)
		}
		_ = h.audit.LogSystem("caddyfile_restored", detail)
		if h.notifier != nil {
			h.notifier.Notify(notify.Event{Kind: models.NotifyConfigDrift, Key: "caddyfile_changed", Title: "Caddyfile changed outside CMDdy", Message: detail})
		}
		log.Printf("caddyfile guard: %s", detail)
	}

	// The admin API address can change between runs (Unix socket on Linux): the applied
	// configuration must use the current one, or CMDdy can't reach Caddy.
	if cur, err := os.ReadFile(path); err == nil {
		if patched, changed := caddyfile.PatchAdminLine(string(cur), h.generator.AdminLine()); changed {
			if err := os.WriteFile(path, []byte(patched), 0o600); err != nil {
				return fmt.Errorf("write Caddyfile: %w", err)
			}
			h.recordApplied(patched)
			applied = []byte(patched)
			log.Printf("caddyfile guard: admin API address updated to %s", strings.TrimSpace(h.generator.AdminLine()))
		}
	}

	// Nothing pending: rebuild so Caddy starts from the current settings.
	if !h.hasPendingChanges() {
		content, err := h.generator.Render()
		if err != nil || content == string(applied) {
			return nil
		}
		if _, verr := h.supervisor.Validate(content); verr != nil {
			log.Printf("caddyfile guard: rebuilt Caddyfile does not validate, keeping the applied one: %v", verr)
			return nil
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return fmt.Errorf("write Caddyfile: %w", err)
		}
		h.recordApplied(content)
	}
	return nil
}

// checkCaddyfileDrift runs from the background loop: it only puts the expected file back
// (and reports it); it never rebuilds or touches the running Caddy.
func (h *Handler) checkCaddyfileDrift() {
	cfGuardMu.Lock()
	defer cfGuardMu.Unlock()
	path := h.generator.CaddyfilePath()
	applied, aerr := os.ReadFile(h.appliedCopyPath())
	if aerr != nil {
		return
	}
	disk, derr := os.ReadFile(path)
	if derr == nil && string(disk) == string(applied) {
		return
	}
	detail := "The Caddyfile was deleted outside CMDdy; the last applied version was put back."
	if derr == nil {
		aside := fmt.Sprintf("%s.changed-%s", path, time.Now().Format("20060102-150405"))
		_ = os.WriteFile(aside, disk, 0o600)
		detail = fmt.Sprintf("The Caddyfile was changed outside CMDdy. The changed file was kept as %s and the last applied version was put back. The running Caddy was not affected.", filepath.Base(aside))
	}
	if err := os.WriteFile(path, applied, 0o600); err != nil {
		return
	}
	_ = h.audit.LogSystem("caddyfile_restored", detail)
	if h.notifier != nil {
		h.notifier.Notify(notify.Event{Kind: models.NotifyConfigDrift, Key: "caddyfile_changed", Title: "Caddyfile changed outside CMDdy", Message: detail})
	}
}
