package handlers

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sergi/go-diff/diffmatchpatch"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/middleware"
)

// DiffLine is one line of a unified diff. Op is " " (same), "-" (removed), "+" (added)
// or "~" (skipped unchanged lines; Text says how many).
type DiffLine struct {
	Op   string `json:"op"`
	Text string `json:"text"`
	A    int    `json:"a,omitempty"` // line number in the old text
	B    int    `json:"b,omitempty"` // line number in the new text
	// Marks are the changed parts of a removed or added line that pairs with a line on the
	// other side: [start, end) in characters (Unicode code points).
	Marks [][2]int `json:"marks,omitempty"`
	// Host is the id of the host whose section of the Caddyfile holds the line (0 = none).
	Host int64 `json:"host,omitempty"`
}

// DiffResult is a line diff with counts.
type DiffResult struct {
	Lines   []DiffLine `json:"lines"`
	Added   int        `json:"added"`
	Removed int        `json:"removed"`
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// diffLines compares two texts line by line and keeps ctx unchanged lines around changes.
func diffLines(oldText, newText string, ctx int) DiffResult {
	a, b := splitLines(oldText), splitLines(newText)
	// Trim the common prefix and suffix; what's left is usually small.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	am, bm := a[pre:len(a)-suf], b[pre:len(b)-suf]

	var ops []DiffLine
	for i := 0; i < pre; i++ {
		ops = append(ops, DiffLine{Op: " ", Text: a[i], A: i + 1, B: i + 1})
	}
	n, m := len(am), len(bm)
	if n*m > 9_000_000 {
		for i, l := range am {
			ops = append(ops, DiffLine{Op: "-", Text: l, A: pre + i + 1})
		}
		for j, l := range bm {
			ops = append(ops, DiffLine{Op: "+", Text: l, B: pre + j + 1})
		}
	} else {
		// LCS table, built from the end.
		w := m + 1
		t := make([]int32, (n+1)*w)
		for i := n - 1; i >= 0; i-- {
			for j := m - 1; j >= 0; j-- {
				if am[i] == bm[j] {
					t[i*w+j] = t[(i+1)*w+j+1] + 1
				} else if t[(i+1)*w+j] >= t[i*w+j+1] {
					t[i*w+j] = t[(i+1)*w+j]
				} else {
					t[i*w+j] = t[i*w+j+1]
				}
			}
		}
		i, j := 0, 0
		for i < n || j < m {
			switch {
			case i < n && j < m && am[i] == bm[j]:
				ops = append(ops, DiffLine{Op: " ", Text: am[i], A: pre + i + 1, B: pre + j + 1})
				i++
				j++
			case i < n && (j == m || t[(i+1)*w+j] >= t[i*w+j+1]):
				ops = append(ops, DiffLine{Op: "-", Text: am[i], A: pre + i + 1})
				i++
			default:
				ops = append(ops, DiffLine{Op: "+", Text: bm[j], B: pre + j + 1})
				j++
			}
		}
	}
	for k := 0; k < suf; k++ {
		ia, ib := len(a)-suf+k, len(b)-suf+k
		ops = append(ops, DiffLine{Op: " ", Text: a[ia], A: ia + 1, B: ib + 1})
	}

	markWords(ops)
	markHosts(ops)

	res := DiffResult{Lines: []DiffLine{}}
	keep := make([]bool, len(ops))
	for k, o := range ops {
		if o.Op == " " {
			continue
		}
		if o.Op == "+" {
			res.Added++
		} else {
			res.Removed++
		}
		for d := k - ctx; d <= k+ctx; d++ {
			if d >= 0 && d < len(ops) {
				keep[d] = true
			}
		}
	}
	skipped := 0
	for k, o := range ops {
		if !keep[k] {
			skipped++
			continue
		}
		if skipped > 0 {
			res.Lines = append(res.Lines, DiffLine{Op: "~", Text: strconv.Itoa(skipped) + " unchanged lines"})
			skipped = 0
		}
		res.Lines = append(res.Lines, o)
	}
	if skipped > 0 && len(res.Lines) > 0 {
		res.Lines = append(res.Lines, DiffLine{Op: "~", Text: strconv.Itoa(skipped) + " unchanged lines"})
	}
	return res
}

// hostCommentRe matches the generator's host header comment ("# Host: name (id 7, type http)").
var hostCommentRe = regexp.MustCompile(`^\s*# Host: .* \(id (\d+), type [^)]*\)$`)

// markHosts tags every line with the host whose header comment last preceded it, so
// the UI can jump to a host's part of the diff. The "# ====" bar above a header
// belongs to that header's host.
func markHosts(ops []DiffLine) {
	var cur int64
	for k := range ops {
		if m := hostCommentRe.FindStringSubmatch(ops[k].Text); m != nil {
			cur, _ = strconv.ParseInt(m[1], 10, 64)
			if k > 0 && strings.HasPrefix(strings.TrimSpace(ops[k-1].Text), "# ====") {
				ops[k-1].Host = cur
			}
		}
		ops[k].Host = cur
	}
}

// markWords pairs each run of removed lines with the added lines that follow it (first
// with first, and so on) and marks the parts of each pair that changed.
func markWords(ops []DiffLine) {
	for k := 0; k < len(ops); {
		if ops[k].Op != "-" {
			k++
			continue
		}
		del := k
		for k < len(ops) && ops[k].Op == "-" {
			k++
		}
		add := k
		for k < len(ops) && ops[k].Op == "+" {
			k++
		}
		for i := 0; del+i < add && add+i < k; i++ {
			ops[del+i].Marks, ops[add+i].Marks = lineMarks(ops[del+i].Text, ops[add+i].Text)
		}
	}
}

// lineMarks diffs two lines by character, cleaned up to whole words, and returns the
// changed ranges of each. Lines that share too little get no marks: the whole line
// changed, and its colour already says so.
func lineMarks(a, b string) (am, bm [][2]int) {
	const maxLine = 2000
	if len(a) > maxLine || len(b) > maxLine {
		return nil, nil
	}
	dmp := diffmatchpatch.New()
	dmp.DiffTimeout = 50 * time.Millisecond
	diffs := dmp.DiffCleanupSemantic(dmp.DiffMain(a, b, false))
	same, ai, bi := 0, 0, 0
	for _, d := range diffs {
		n := utf8.RuneCountInString(d.Text)
		switch d.Type {
		case diffmatchpatch.DiffEqual:
			same += n
			ai += n
			bi += n
		case diffmatchpatch.DiffDelete:
			am = append(am, [2]int{ai, ai + n})
			ai += n
		case diffmatchpatch.DiffInsert:
			bm = append(bm, [2]int{bi, bi + n})
			bi += n
		}
	}
	shorter := min(utf8.RuneCountInString(a), utf8.RuneCountInString(b))
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" || same*2 < shorter {
		return nil, nil
	}
	return am, bm
}

// handleConfigDiff shows what Apply would change: the applied Caddyfile against a fresh render,
// the hosts with unapplied edits, and (with ?validate=1) whether Caddy accepts the new config.
func (h *Handler) handleConfigDiff(w http.ResponseWriter, r *http.Request) {
	rendered, err := h.generator.Render()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	appliedText, appliedOK := h.appliedText()
	applied := []byte(appliedText)
	type pendingHost struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	pend := []pendingHost{}
	for _, ho := range h.visibleHosts(r) {
		if ho.Pending {
			pend = append(pend, pendingHost{ID: ho.ID, Name: ho.Name, Enabled: ho.Enabled})
		}
	}
	resp := map[string]interface{}{
		"applied_exists": appliedOK,
		"changed":        string(applied) != rendered,
		"pending_hosts":  pend,
		"running":        h.supervisor.Status().Running,
	}
	// The diff never shows credentials, and only someone who may see every
	// host sees it at all (it spans every site in the Caddyfile).
	if h.canViewAllHosts(r) {
		resp["diff"] = diffLines(caddyfile.Redact(string(applied)), caddyfile.Redact(rendered), 3)
	} else {
		d := diffLines(string(applied), rendered, 0)
		resp["diff"] = DiffResult{Lines: []DiffLine{}, Added: d.Added, Removed: d.Removed}
		resp["diff_hidden"] = true
	}
	if gs, err := h.db.GetGlobalSettings(); err == nil && gs != nil {
		resp["global_pending"] = gs.PendingReload
	}
	if r.URL.Query().Get("validate") == "1" {
		out, verr := h.supervisor.Validate(rendered)
		resp["valid"] = verr == nil
		if verr != nil {
			resp["error"] = firstErrorLine(out, verr)
			resp["output"] = caddyfile.Redact(out)
		}
	}
	middleware.JSONResponse(w, http.StatusOK, resp)
}
