package caddyfile

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Line provenance: while a host is rendered, marker lines ("\x00+source" to start a
// section, "\x00-" to end it) record which setting produced the lines that follow. The
// markers are removed before the Caddyfile is used; the Advanced (Code) view shows them.

const srcMark = "\x00"

func pushSrc(buf *strings.Builder, src string) {
	buf.WriteString(srcMark + "+" + strings.ReplaceAll(src, "\n", " ") + "\n")
}

func popSrc(buf *strings.Builder) {
	buf.WriteString(srcMark + "-\n")
}

// stripSrc removes the markers and returns the clean text and, for every line of it (as
// splitNonEmptyTrailing splits it), the source that produced the line.
func stripSrc(marked, fallback string) (string, []string) {
	var clean strings.Builder
	var srcs []string
	var stack []string
	for _, l := range strings.Split(marked, "\n") {
		if strings.HasPrefix(l, srcMark) {
			if strings.HasPrefix(l, srcMark+"+") {
				stack = append(stack, l[2:])
			} else if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		clean.WriteString(l + "\n")
		s := fallback
		if len(stack) > 0 {
			s = stack[len(stack)-1]
		}
		srcs = append(srcs, s)
	}
	out := strings.TrimSuffix(clean.String(), "\n")
	n := len(splitNonEmptyTrailing(out))
	if len(srcs) > n {
		srcs = srcs[:n]
	}
	return out, srcs
}

// caddyTokens splits Caddyfile text into tokens the way Caddy's lexer does for braces:
// quoted ("..." with \ escapes) and backtick strings are one token, # starts a comment at the
// start of a token. It reports heredocs (<<MARKER), which it does not follow.
func caddyTokens(s string) (tokens []string, heredoc, unclosed bool) {
	rs := []rune(s)
	i := 0
	for i < len(rs) {
		c := rs[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '#':
			for i < len(rs) && rs[i] != '\n' {
				i++
			}
		case c == '"' || c == '`':
			// Like Caddy's lexer, a quote only starts a quoted token at the start of a token,
			// and the token ends at the closing quote.
			j := i + 1
			for j < len(rs) && rs[j] != c {
				if c == '"' && rs[j] == '\\' && j+1 < len(rs) {
					j++
				}
				j++
			}
			if j >= len(rs) {
				return append(tokens, string(rs[i:])), heredoc, true
			}
			tokens = append(tokens, string(rs[i:j+1]))
			i = j + 1
		default:
			if c == '<' && i+2 < len(rs) && rs[i+1] == '<' && (unicode.IsLetter(rs[i+2]) || rs[i+2] == '_') {
				heredoc = true
			}
			j := i
			for j < len(rs) && !unicode.IsSpace(rs[j]) {
				j++
			}
			tokens = append(tokens, string(rs[i:j]))
			i = j
		}
	}
	return tokens, heredoc, unclosed
}

// CheckSnippet makes sure user-written Caddyfile text stays inside the block it is put in:
// every "{" it opens is closed, it never closes a block it did not open, quotes are closed,
// and it has no heredocs. Without this a snippet could close the host's block and add
// another site (or global options) to the Caddyfile.
func CheckSnippet(s string) error {
	if strings.ContainsRune(s, 0) {
		return fmt.Errorf("the text contains a NUL character")
	}
	toks, heredoc, unclosed := caddyTokens(s)
	if unclosed {
		return fmt.Errorf("a quoted string is not closed")
	}
	if heredoc {
		return fmt.Errorf("heredocs (<<END ... END) are not allowed in custom code; use a quoted string instead")
	}
	depth := 0
	for i, t := range toks {
		switch t {
		case "{":
			depth++
		case "}":
			depth--
			if depth < 0 {
				return fmt.Errorf("a closing } has no matching { in this code; custom code must stay inside the block it is added to and can't end the host's block or start another site")
			}
		case "import":
			// An imported file is spliced in as tokens, so it could close the host's block.
			// Only named snippets (defined in the Caddyfile) may be imported.
			if i+1 < len(toks) && strings.ContainsAny(strings.Trim(toks[i+1], "\"`"), "/\\*?.") {
				return fmt.Errorf("import %s: custom code can import a snippet by name, not a file", truncate(toks[i+1], 40))
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("%d { not closed; every block in custom code must be closed with }", depth)
	}
	// {$NAME} is replaced by Caddy before it reads the file, so its value must not hold
	// anything that changes the structure.
	for _, m := range envPlaceholderRe.FindAllStringSubmatch(s, -1) {
		name := strings.SplitN(m[1], ":", 2)[0]
		if strings.ContainsAny(os.Getenv(name), "{}\"`#\n\r") {
			return fmt.Errorf("{$%s} holds braces, quotes or line breaks; use {env.%s} instead, which Caddy fills in at request time", name, name)
		}
	}
	return nil
}

var envPlaceholderRe = regexp.MustCompile(`\{\$([A-Za-z_][A-Za-z0-9_]*(?::[^}]*)?)\}`)

// siteHeaders lists the tokens in front of each top-level block ("example.com {"),
// in order. Custom code must leave this list exactly as the host's own fields make it.
func siteHeaders(text string) []string {
	toks, _, _ := caddyTokens(text)
	var out []string
	var cur []string
	depth := 0
	for _, t := range toks {
		switch t {
		case "{":
			if depth == 0 {
				out = append(out, strings.Join(cur, " "))
				cur = nil
			}
			depth++
			continue
		case "}":
			depth--
			continue
		}
		if depth == 0 {
			cur = append(cur, t)
		}
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, " ")+" (no block)")
	}
	return out
}

// hostInsertRange returns the line indexes (as used by custom blocks: "insert after line
// i" = i) where custom code may go: inside the host's main site block only.
func hostInsertRange(baseLines []string) (lo, hi int, ok bool) {
	depth := 0
	open, closeAt := -1, -1
	for i, l := range baseLines {
		toks, _, _ := caddyTokens(l)
		for _, t := range toks {
			switch t {
			case "{":
				if depth == 0 {
					open, closeAt = i, -1
				}
				depth++
			case "}":
				depth--
				if depth == 0 && open >= 0 {
					closeAt = i
				}
			}
		}
	}
	if open < 0 || closeAt <= open {
		return 0, 0, false
	}
	return open + 1, closeAt, true
}

// hostAllowedAddrs lists the site addresses a host's Caddyfile text may contain at the top
// level: its own addresses and the port-80 redirect addresses.
func (g *Generator) hostAllowedAddrs(host *models.Host, gs *models.GlobalSettings) map[string]bool {
	ok := map[string]bool{}
	for _, a := range g.siteAddresses(host, g.forceHTTPS(host, gs)) {
		ok[a] = true
	}
	for _, a := range g.siteAddresses(host, false) {
		ok[a] = true
	}
	for _, n := range siteNames(host) {
		ok["http://"+n] = true
		ok["https://"+n] = true
		ok[n] = true
	}
	return ok
}

// checkHostText is the last safety check on a rendered host: whatever its fields contain,
// the text may only hold the host's own site blocks. Braces must balance, and every token
// outside a block must be one of the host's addresses, so no field or custom code can add
// another site or global options to the Caddyfile.
func checkHostText(text string, allowed map[string]bool) error {
	toks, heredoc, unclosed := caddyTokens(text)
	if unclosed {
		return fmt.Errorf("a quoted string is not closed")
	}
	if heredoc {
		return fmt.Errorf("heredocs are not allowed")
	}
	depth := 0
	for _, t := range toks {
		switch t {
		case "{":
			depth++
			continue
		case "}":
			depth--
			if depth < 0 {
				return fmt.Errorf("a } closes more blocks than were opened")
			}
			continue
		}
		if depth == 0 {
			a := strings.TrimSuffix(t, ",")
			if a != "" && !allowed[a] {
				return fmt.Errorf("unexpected %q outside the host's block (a field or custom code breaks out of the host)", truncate(a, 40))
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("%d block(s) not closed", depth)
	}
	return nil
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
