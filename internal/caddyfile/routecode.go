package caddyfile

import (
	"fmt"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Route code: custom code that belongs to one route is kept with LineIndex counted
// inside that route's handle block (1 = right after the handle line, up to the line
// before its closing brace). It can only be edited from the route's own Advanced
// (Code) tab; the host's code view shows it read-only.

// routeRanges finds each enabled route's handle block in the host's base lines:
// [first line, closing-brace line].
func (g *Generator) routeRanges(host *models.Host, baseLines, srcs []string) map[int64][2]int {
	out := map[int64][2]int{}
	if host.Type == "l4" {
		return out
	}
	routes, err := g.db.ListEnabledRoutesByHost(host.ID)
	if err != nil {
		return out
	}
	hl := hostLabel(host)
	for i := range routes {
		lab := routeLabel(hl, i, &routes[i])
		start := -1
		for j := range srcs {
			if srcs[j] == lab && j < len(baseLines) {
				start = j
				break
			}
		}
		if start < 0 {
			continue
		}
		depth, opened := 0, false
		for j := start; j < len(baseLines); j++ {
			toks, _, _ := caddyTokens(baseLines[j])
			for _, t := range toks {
				switch t {
				case "{":
					depth++
					opened = true
				case "}":
					depth--
				}
			}
			if opened && depth <= 0 {
				out[routes[i].ID] = [2]int{start, j}
				break
			}
		}
	}
	return out
}

// inRouteRange reports whether "insert after base line i" falls inside a route block.
func inRouteRange(ranges map[int64][2]int, i int) (int64, bool) {
	for id, r := range ranges {
		if i >= r[0] && i < r[1] {
			return id, true
		}
	}
	return 0, false
}

// placeBlocks turns route code positions into host positions. Code for a route that
// is not in the Caddyfile (disabled) is left out; code at a position outside its
// route is shown as not used.
func placeBlocks(blocks []models.CustomBlock, ranges map[int64][2]int) []models.CustomBlock {
	out := make([]models.CustomBlock, 0, len(blocks))
	for _, cb := range blocks {
		if cb.RouteID == nil {
			out = append(out, cb)
			continue
		}
		r, ok := ranges[*cb.RouteID]
		if !ok {
			continue
		}
		k := cb.LineIndex
		if k < 1 || k > r[1]-r[0] {
			cb.LineIndex = -1
		} else {
			cb.LineIndex = r[0] + k
		}
		out = append(out, cb)
	}
	return out
}

// RouteInsertAllowed reports whether route code may go after route line k.
func (g *Generator) RouteInsertAllowed(routeID int64, k int) bool {
	rt, err := g.db.GetRoute(routeID)
	if err != nil || rt.Disabled || rt.Type == "l4" {
		return false
	}
	host, err := g.db.GetHost(rt.HostID)
	if err != nil || host.Type == "l4" {
		return false
	}
	gs, err := g.db.GetGlobalSettings()
	if err != nil {
		gs = &models.GlobalSettings{}
	}
	base, srcs, err := g.renderHostBaseSrc(host, gs)
	if err != nil {
		return false
	}
	r, ok := g.routeRanges(host, splitNonEmptyTrailing(base), srcs)[routeID]
	return ok && k >= 1 && k <= r[1]-r[0]
}

// GetRouteLineMap returns the lines of one route's handle block, numbered from 1, with
// the places where route code can go and the route's own code.
func (g *Generator) GetRouteLineMap(routeID int64) ([]ConfigLine, error) {
	rt, err := g.db.GetRoute(routeID)
	if err != nil {
		return nil, err
	}
	if rt.Disabled {
		return nil, fmt.Errorf("this route is turned off; turn it on to edit its code")
	}
	all, err := g.GetLineMap(rt.HostID)
	if err != nil {
		return nil, err
	}
	var out []ConfigLine
	for _, l := range all {
		if l.RouteID != routeID {
			continue
		}
		l.InsertIndex = l.RouteIndex
		if l.CustomBlockID == 0 || l.RouteCode {
			out = append(out, l)
		}
	}
	for i := range out {
		out[i].Number = i + 1
	}
	return out, nil
}

// checkRouteScopes makes sure every route block in the final text still closes on its
// own closing line: no code inside it ends it early.
func checkRouteScopes(lines []string, spans map[int64][2]int) error {
	for id, sp := range spans {
		depth, opened := 0, false
		for j := sp[0]; j <= sp[1] && j < len(lines); j++ {
			toks, _, _ := caddyTokens(lines[j])
			for _, t := range toks {
				switch t {
				case "{":
					depth++
					opened = true
				case "}":
					depth--
				}
			}
			if opened && depth <= 0 && j != sp[1] {
				return fmt.Errorf("route %d: its custom code closes the route block early; route code must stay inside the route", id)
			}
		}
		if depth != 0 {
			return fmt.Errorf("route %d: its block is not closed properly", id)
		}
	}
	return nil
}

func routeOf(cb models.CustomBlock) int64 {
	if cb.RouteID == nil {
		return 0
	}
	return *cb.RouteID
}

var _ = strings.TrimSpace
