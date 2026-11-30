package handlers

import (
	"log"
	"os"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/health"
)

// pageNeedsApply reports whether a shown down page is missing from the running Caddyfile.
func (h *Handler) pageNeedsApply(id int64) bool {
	data, err := os.ReadFile(h.generator.CaddyfilePath())
	if err != nil {
		return false
	}
	return !strings.Contains(string(data), health.PageFile(id))
}

// autoApplyForPage reloads Caddy when a down page (backend or sign-in) has to be shown but
// the running configuration doesn't contain its switch yet. Depending on the health
// setting it only does so when there are no other unapplied edits.
func (h *Handler) autoApplyForPage(id int64) {
	time.Sleep(2 * time.Second) // let several pages switch on together
	h.autoMu.Lock()
	defer h.autoMu.Unlock()
	if !h.pageNeedsApply(id) || !h.supervisor.Status().Running {
		return
	}
	hs := h.db.GetHealthSettings()
	mode := hs.AutoApply
	if mode == "never" {
		return
	}
	// Would the freshly generated config include the switch at all?
	content, err := h.generator.Render()
	if err != nil || !strings.Contains(content, health.PageFile(id)) {
		return
	}
	if mode != "always" {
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
		if h.db.GetHealthSettings().AutoApply == "never" {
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
