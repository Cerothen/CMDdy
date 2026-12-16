package handlers

import (
	"log"
	"os"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/models"
)

// pageNeedsApply reports whether a shown down page is missing from the running Caddyfile.
func (h *Handler) pageNeedsApply(id int64) bool {
	data, ok := h.appliedText()
	if !ok {
		return false
	}
	return !strings.Contains(data, health.PageFile(id))
}

// autoApplyForPage reloads Caddy when a down page (backend or sign-in) has to be shown but
// the running configuration doesn't contain its switch yet. The health setting picks how:
// temp_caddyfile adds just the switch to the running Caddyfile (other unapplied changes
// stay unapplied), clean_only applies only when nothing else is unapplied, apply_all
// applies everything, disabled never reloads.
func (h *Handler) autoApplyForPage(id int64) {
	time.Sleep(2 * time.Second) // let several pages switch on together
	h.autoMu.Lock()
	defer h.autoMu.Unlock()
	if !h.pageNeedsApply(id) || !h.supervisor.Status().Running {
		return
	}
	mode := models.NormalizeAutoApply(h.db.GetHealthSettings().AutoApply)
	if mode == models.AutoApplyDisabled {
		return
	}
	if mode == models.AutoApplyTemp && id > 0 {
		if done, err := h.applyDownPageOnly(id); done {
			if err != nil {
				log.Printf("auto-reload for down page: %v", err)
				_ = h.audit.LogSystem("auto_apply_failed", err.Error())
				return
			}
			_ = h.audit.LogSystem("auto_apply", "Caddy reloaded with the down page added to the running Caddyfile (other unapplied changes left as they are)")
			return
		}
		mode = models.AutoApplyClean // the host's block isn't in the running file as generated now
	}
	// Would the freshly generated config include the switch at all?
	content, err := h.generator.Render()
	if err != nil || !strings.Contains(content, health.PageFile(id)) {
		return
	}
	if mode != models.AutoApplyAll {
		hosts, _ := h.db.ListHosts()
		for _, ho := range hosts {
			if ho.Pending && ho.ID != id {
				_ = h.audit.LogSystem("auto_apply_skipped", "A down page needs an apply, but other hosts have unapplied changes; apply them to show it")
				return
			}
		}
	}
	applied, err := h.applyConfig(false)
	if err != nil {
		log.Printf("auto-apply for down page: %v", err)
		_ = h.audit.LogSystem("auto_apply_failed", err.Error())
		return
	}
	_, _ = h.takeSnapshot(applied, "system", "Applied automatically to show a down page", true)
	_ = h.audit.LogSystem("auto_apply", "Caddy reloaded automatically so the down page can be shown")
}

// applyDownPageOnly reloads Caddy with the running Caddyfile plus the host's down page
// switch. done is false when the switch can't be added that way.
func (h *Handler) applyDownPageOnly(id int64) (done bool, err error) {
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	prev, ok := h.appliedText()
	if !ok {
		return false, nil
	}
	content, ok := h.generator.SpliceDownPage(prev, id)
	if !ok || content == prev {
		return false, nil
	}
	h.recordApplied(content)
	if err := h.supervisor.ReloadContent(content); err != nil {
		h.recordApplied(prev)
		return true, err
	}
	return true, nil
}

// runAutoApplyWatch re-checks every minute for shown down pages the running config can't
// serve (for example after a restart, or once other unapplied edits have been applied).
func (h *Handler) runAutoApplyWatch(stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	listSeen := map[string]time.Time{}
	h.checkListFiles(listSeen) // remember the current state
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		h.checkListFiles(listSeen)
		h.checkCaddyfileDrift()
		if models.NormalizeAutoApply(h.db.GetHealthSettings().AutoApply) == models.AutoApplyDisabled {
			continue
		}
		for id, st := range h.health.All() {
			if st.PageShown && h.pageNeedsApply(id) {
				h.autoApplyForPage(id)
				break
			}
		}
		for id, st := range h.health.Providers() {
			if st.PageShown && h.pageNeedsApply(-id) {
				h.autoApplyForPage(-id)
				break
			}
		}
	}
}

// checkListFiles re-applies the configuration when a list file used by an IP access list
// changes (its addresses are written into the Caddyfile). Pending host edits are never
// applied by this: the reload is skipped until they are applied.
func (h *Handler) checkListFiles(seen map[string]time.Time) {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return
	}
	used := map[int64]bool{}
	for _, ho := range hosts {
		if ho.Enabled && ho.Type != "l4" && ho.AccessListID != nil {
			used[*ho.AccessListID] = true
		}
	}
	changed := ""
	first := len(seen) == 0
	for id := range used {
		al, err := h.db.GetAccessList(id)
		if err != nil {
			continue
		}
		for _, f := range h.generator.AccessListFiles(al) {
			var mt time.Time
			if fi, err := os.Stat(f); err == nil {
				mt = fi.ModTime()
			}
			if prev, ok := seen[f]; ok && !prev.Equal(mt) {
				changed = f
			} else if !ok && !first {
				seen[f] = mt
				continue
			}
			seen[f] = mt
		}
	}
	if changed == "" || !h.supervisor.Status().Running {
		return
	}
	h.autoMu.Lock()
	defer h.autoMu.Unlock()
	for _, ho := range hosts {
		if ho.Pending {
			_ = h.audit.LogSystem("auto_apply_skipped", "IP list file "+changed+" changed, but some hosts have unapplied changes; apply them to use the new list")
			return
		}
	}
	applied, err := h.applyConfig(false)
	if err != nil {
		_ = h.audit.LogSystem("auto_apply_failed", "IP list file "+changed+" changed: "+err.Error())
		return
	}
	_, _ = h.takeSnapshot(applied, "system", "Applied automatically after an IP list file changed", true)
	_ = h.audit.LogSystem("auto_apply", "Caddy reloaded automatically because IP list file "+changed+" changed")
}

// applyBanRanges reloads Caddy when the active banned CIDR ranges change: unlike single
// addresses (ban files), ranges are part of the Caddyfile. With other unapplied changes
// waiting, or Caddy stopped, the fail2ban hosts are only marked as pending.
func (h *Handler) applyBanRanges() { h.applyFail2BanConfig("banned IP ranges") }

// applyNeverBanHosts does the same when a hostname in the fail2ban whitelist resolves to
// different addresses (or an old address's grace period ends).
func (h *Handler) applyNeverBanHosts() { h.applyFail2BanConfig("never-ban hostname addresses") }

func (h *Handler) applyFail2BanConfig(what string) {
	h.autoMu.Lock()
	defer h.autoMu.Unlock()
	if !h.supervisor.Status().Running || h.hasUnapplied() {
		h.db.MarkFail2BanHostsPending()
		_ = h.audit.LogSystem("auto_apply_skipped", "The "+what+" changed, but other changes are unapplied or Caddy is stopped; apply to update them")
		return
	}
	if _, err := h.applyConfig(false); err != nil {
		log.Printf("auto-apply for %s: %v", what, err)
		h.db.MarkFail2BanHostsPending()
		_ = h.audit.LogSystem("auto_apply_failed", err.Error())
		return
	}
	_ = h.audit.LogSystem("auto_apply", "Caddy reloaded automatically to update the "+what)
}

// hasUnapplied reports whether any host or global setting has unapplied changes.
func (h *Handler) hasUnapplied() bool {
	if gs, err := h.db.GetGlobalSettings(); err == nil && gs.PendingReload {
		return true
	}
	hosts, _ := h.db.ListHosts()
	for _, ho := range hosts {
		if ho.Pending {
			return true
		}
	}
	return false
}
