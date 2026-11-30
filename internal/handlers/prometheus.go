package handlers

import (
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Prometheus text output for the statistics API (<stats_api_path>/metrics or
// ?format=prometheus). Every number in the JSON becomes a gauge:
//
//	cmddy_<group>_<field>              for the global groups
//	cmddy_host_<group>_<field>{host=…} for each host
//
// Text fields named "state" become <group>_state{state="…"} 1, booleans become 0/1,
// nested counts (by_outcome) get a label named after the map, and times become Unix
// seconds. Other text is left out.

const promPrefix = "cmddy_"

type promWriter struct {
	lines map[string][]string // metric name -> sample lines
}

func promName(parts ...string) string {
	var b strings.Builder
	b.WriteString(promPrefix)
	for i, p := range parts {
		if i > 0 {
			b.WriteByte('_')
		}
		for _, c := range strings.ToLower(p) {
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
				b.WriteRune(c)
			} else {
				b.WriteByte('_')
			}
		}
	}
	return b.String()
}

func promEscape(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return strings.ReplaceAll(v, `"`, `\"`)
}

func promLabels(l [][2]string) string {
	if len(l) == 0 {
		return ""
	}
	parts := make([]string, 0, len(l))
	for _, kv := range l {
		parts = append(parts, fmt.Sprintf(`%s="%s"`, kv[0], promEscape(kv[1])))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func (p *promWriter) add(name string, labels [][2]string, v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	p.lines[name] = append(p.lines[name], name+promLabels(labels)+" "+strconv.FormatFloat(v, 'g', -1, 64))
}

func promNumber(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float64:
		return x, true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case time.Time:
		if x.IsZero() {
			return 0, false
		}
		return float64(x.Unix()), true
	case *time.Time:
		if x == nil || x.IsZero() {
			return 0, false
		}
		return float64(x.Unix()), true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return float64(rv.Int()), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return float64(rv.Uint()), true
	case reflect.Float32, reflect.Float64:
		return rv.Float(), true
	}
	return 0, false
}

// group writes one statistics group (a map of fields).
func (p *promWriter) group(base []string, m map[string]any, labels [][2]string) {
	for k, v := range m {
		switch x := v.(type) {
		case map[string]any:
			p.group(append(append([]string{}, base...), k), x, labels)
		case map[string]int64:
			name := promName(append(append([]string{}, base...), k)...)
			label := strings.TrimPrefix(k, "by_")
			for kk, n := range x {
				p.add(name, append(append([][2]string{}, labels...), [2]string{label, kk}), float64(n))
			}
		case string:
			if k == "state" && x != "" {
				p.add(promName(append(append([]string{}, base...), "state")...), append(append([][2]string{}, labels...), [2]string{"state", x}), 1)
			}
		default:
			if f, ok := promNumber(v); ok {
				p.add(promName(append(append([]string{}, base...), k)...), labels, f)
			}
		}
	}
}

// statsPrometheus turns buildStats output into Prometheus text exposition format.
func statsPrometheus(out map[string]any) string {
	p := &promWriter{lines: map[string][]string{}}
	if g, ok := out["global"].(map[string]any); ok {
		for name, grp := range g {
			if m, ok := grp.(map[string]any); ok {
				p.group([]string{name}, m, nil)
			}
		}
	}
	if hs, ok := out["hosts"].([]map[string]any); ok {
		for _, e := range hs {
			first := ""
			if names, ok := e["hostnames"].([]string); ok && len(names) > 0 {
				first = names[0]
			}
			labels := [][2]string{{"host", fmt.Sprint(e["name"])}, {"hostname", first}, {"id", fmt.Sprint(e["id"])}}
			if en, ok := e["enabled"].(bool); ok {
				v := 0.0
				if en {
					v = 1
				}
				p.add(promName("host", "enabled"), labels, v)
			}
			for k, v := range e {
				if m, ok := v.(map[string]any); ok {
					p.group([]string{"host", k}, m, labels)
				}
			}
		}
	}
	names := make([]string, 0, len(p.lines))
	for n := range p.lines {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "# TYPE %s gauge\n", n)
		ls := p.lines[n]
		sort.Strings(ls)
		for _, l := range ls {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
