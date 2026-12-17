package disclosure

import (
	"bytes"
	"regexp"
	"unicode"
	"unicode/utf8"
)

// Token is one candidate string the canary rule hashes: its bytes and the
// spans of the text they come from (more than one for a joined token).
type Token struct {
	Value []byte
	Spans [][2]int
	Kind  string
}

var (
	tokDQ       = regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"`)
	tokSQ       = regexp.MustCompile(`'((?:[^'\\\n]|\\.)*)'`)
	tokBQ       = regexp.MustCompile("`([^`]*)`")
	tokRun      = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	tokLinePart = regexp.MustCompile("^[ \\t]*[\"'`]?([A-Za-z0-9+/=_-]{16,})[\"'`]?[ \\t]*(?:\\+|,)?[ \\t]*$")
	pemValid    = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
	pemEscNL    = regexp.MustCompile(`\\[nr]`)
)

// Tokenize returns the candidate strings of text that a canary list is
// compared with: quoted literals ("…", '…', `…`) and adjacent literals
// joined with + or whitespace, base64 and hex runs of at least 16
// characters, stand-alone hex words of at least 6 characters (lower-cased),
// consecutive lines that each hold only a base64 piece (joined), PEM bodies
// (canonicalised), IPv4 literals and 12-digit numbers. A value is hashed
// as the bytes it is made of.
func Tokenize(text []byte) []Token {
	var toks []Token
	toks = append(toks, quotedTokens(text, tokDQ, "dq")...)
	toks = append(toks, quotedTokens(text, tokSQ, "sq")...)
	for _, m := range tokBQ.FindAllSubmatchIndex(text, -1) {
		toks = append(toks, Token{Value: text[m[2]:m[3]], Spans: [][2]int{{m[2], m[3]}}, Kind: "bq"})
	}
	for _, m := range tokRun.FindAllIndex(text, -1) {
		toks = append(toks, Token{Value: text[m[0]:m[1]], Spans: [][2]int{{m[0], m[1]}}, Kind: "run"})
	}
	for _, sp := range hexWords(text) {
		toks = append(toks, Token{Value: bytes.ToLower(text[sp[0]:sp[1]]), Spans: [][2]int{sp}, Kind: "hexword"})
	}
	toks = append(toks, lineTokens(text)...)
	toks = append(toks, pemTokens(text)...)
	for _, sp := range ipv4Literals(text) {
		toks = append(toks, Token{Value: text[sp[0]:sp[1]], Spans: [][2]int{sp}, Kind: "ipv4"})
	}
	for _, sp := range digitRuns(text, 12) {
		toks = append(toks, Token{Value: text[sp[0]:sp[1]], Spans: [][2]int{sp}, Kind: "digits"})
	}
	return toks
}

// quotedTokens is each literal of rx (its first group) and each group of
// two or more literals separated only by whitespace and at most one +.
func quotedTokens(text []byte, rx *regexp.Regexp, kind string) []Token {
	var toks []Token
	var group [][]int
	flush := func() {
		if len(group) >= 2 {
			t := Token{Kind: kind + "-join"}
			for _, g := range group {
				t.Value = append(t.Value, text[g[2]:g[3]]...)
				t.Spans = append(t.Spans, [2]int{g[2], g[3]})
			}
			toks = append(toks, t)
		}
	}
	var prev []int
	for _, m := range rx.FindAllSubmatchIndex(text, -1) {
		toks = append(toks, Token{Value: text[m[2]:m[3]], Spans: [][2]int{{m[2], m[3]}}, Kind: kind})
		if prev != nil && joinGap(text[prev[1]:m[0]]) {
			group = append(group, m)
		} else {
			flush()
			group = [][]int{m}
		}
		prev = m
	}
	flush()
	return toks
}

// joinGap reports whether gap is whitespace with at most one + in it.
func joinGap(gap []byte) bool {
	plus := false
	for len(gap) > 0 {
		r, n := utf8.DecodeRune(gap)
		switch {
		case r == '+' && !plus:
			plus = true
		case !isSpace(r):
			return false
		}
		gap = gap[n:]
	}
	return true
}

// isSpace is Python's str whitespace: Unicode spaces plus the separators
// U+001C to U+001F.
func isSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// hexWords are the runs of at least 6 hex digits with no ASCII letter or
// digit on either side.
func hexWords(text []byte) [][2]int {
	var out [][2]int
	for i := 0; i < len(text); {
		if !isHex(text[i]) || (i > 0 && isAlnum(text[i-1])) {
			i++
			continue
		}
		j := i
		for j < len(text) && isHex(text[j]) {
			j++
		}
		if j-i >= 6 && (j == len(text) || !isAlnum(text[j])) {
			out = append(out, [2]int{i, j})
		}
		i = j
	}
	return out
}

// digitRuns are the runs of exactly n ASCII digits.
func digitRuns(text []byte, n int) [][2]int {
	var out [][2]int
	for i := 0; i < len(text); {
		if !isDigit(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isDigit(text[j]) {
			j++
		}
		if j-i == n {
			out = append(out, [2]int{i, j})
		}
		i = j
	}
	return out
}

// ipv4Literals finds dotted quads of 1-3 digit parts with no digit or dot
// before them and no digit (or dot and digit) after them, trying shorter
// parts as a backtracking matcher would.
func ipv4Literals(text []byte) [][2]int {
	var out [][2]int
	for p := 0; p < len(text); {
		if p > 0 && (isDigit(text[p-1]) || text[p-1] == '.') {
			p++
			continue
		}
		if end, ok := ipv4At(text, p, 0); ok {
			out = append(out, [2]int{p, end})
			p = end
			continue
		}
		p++
	}
	return out
}

// ipv4At matches part k (0..3) of a dotted quad at i, longest parts first.
func ipv4At(text []byte, i, k int) (int, bool) {
	for n := 3; n >= 1; n-- {
		if i+n > len(text) {
			continue
		}
		ok := true
		for _, c := range text[i : i+n] {
			if !isDigit(c) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		j := i + n
		if k < 3 {
			if j < len(text) && text[j] == '.' {
				if end, ok := ipv4At(text, j+1, k+1); ok {
					return end, true
				}
			}
			continue
		}
		// (?!\.?\d)
		if j < len(text) && isDigit(text[j]) {
			continue
		}
		if j+1 < len(text) && text[j] == '.' && isDigit(text[j+1]) {
			continue
		}
		return j, true
	}
	return 0, false
}

// lineTokens joins consecutive lines that each hold only one base64 piece
// (optionally quoted and followed by + or ,).
func lineTokens(text []byte) []Token {
	var toks []Token
	var group []struct {
		v  []byte
		sp [2]int
	}
	flush := func() {
		if len(group) >= 2 {
			t := Token{Kind: "lines"}
			for _, g := range group {
				t.Value = append(t.Value, g.v...)
				t.Spans = append(t.Spans, g.sp)
			}
			toks = append(toks, t)
		}
		group = group[:0]
	}
	pos := 0
	for _, line := range bytes.Split(text, []byte("\n")) {
		if m := tokLinePart.FindSubmatchIndex(line); m != nil {
			group = append(group, struct {
				v  []byte
				sp [2]int
			}{line[m[2]:m[3]], [2]int{pos + m[2], pos + m[3]}})
		} else {
			flush()
		}
		pos += len(line) + 1
	}
	flush()
	return toks
}

// pemTokens are the canonical bodies of the PEM blocks of text (a BEGIN
// line, then the first END line with the same label).
func pemTokens(text []byte) []Token {
	var toks []Token
	for _, b := range pemBlocks(text) {
		var spans [][2]int
		for _, r := range b64BodyRuns(text[b.body[0]:b.body[1]]) {
			spans = append(spans, [2]int{b.body[0] + r[0], b.body[0] + r[1]})
		}
		if canon := PEMCanonical(text[b.body[0]:b.body[1]]); canon != nil {
			toks = append(toks, Token{Value: canon, Spans: spans, Kind: "pem"})
		}
	}
	return toks
}

// b64BodyRuns are the runs of at least 4 base64 characters of a PEM body
// that no backslash precedes (the n of an escaped \n starts no run).
func b64BodyRuns(body []byte) [][2]int {
	isB64 := func(c byte) bool { return isAlnum(c) || c == '+' || c == '/' || c == '=' }
	var out [][2]int
	for i := 0; i < len(body); {
		if !isB64(body[i]) {
			i++
			continue
		}
		j := i
		for j < len(body) && isB64(body[j]) {
			j++
		}
		a := i
		if a > 0 && body[a-1] == '\\' {
			a++
		}
		if j-a >= 4 {
			out = append(out, [2]int{a, j})
		}
		i = j
	}
	return out
}

// pemBlock is one PEM block: its whole span, its label and its body span.
type pemBlock struct {
	span  [2]int
	label string
	body  [2]int
}

var (
	pemBegin = []byte("-----BEGIN ")
	pemDash  = []byte("-----")
)

// pemBlocks finds "-----BEGIN <label>-----" (label: A-Z, 0-9 and space),
// then the first "-----END <label>-----" after it.
func pemBlocks(text []byte) []pemBlock {
	var out []pemBlock
	for p := 0; p < len(text); {
		i := bytes.Index(text[p:], pemBegin)
		if i < 0 {
			break
		}
		start := p + i
		l := start + len(pemBegin)
		j := l
		for j < len(text) && (text[j] == ' ' || (text[j] >= 'A' && text[j] <= 'Z') || isDigit(text[j])) {
			j++
		}
		if j == l || !bytes.HasPrefix(text[j:], pemDash) {
			p = start + 1
			continue
		}
		label := string(text[l:j])
		bodyStart := j + len(pemDash)
		end := []byte("-----END " + label + "-----")
		k := bytes.Index(text[bodyStart:], end)
		if k < 0 {
			p = start + 1
			continue
		}
		out = append(out, pemBlock{
			span:  [2]int{start, bodyStart + k + len(end)},
			label: label,
			body:  [2]int{bodyStart, bodyStart + k},
		})
		p = bodyStart + k + len(end)
	}
	return out
}

// PEMCanonical is a PEM body with escaped newlines, joining quotes and
// pluses, commas and whitespace removed, or nil when what is left is not
// base64.
func PEMCanonical(body []byte) []byte {
	b := pemEscNL.ReplaceAll(body, nil)
	b = removeQuoteJoins(b)
	var out []byte
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r != '"' && r != '\'' && r != '`' && r != ',' && !isSpace(r) {
			out = append(out, b[:n]...)
		}
		b = b[n:]
	}
	if len(out) == 0 || !pemValid.Match(out) {
		return nil
	}
	return out
}

// removeQuoteJoins drops each quote, whitespace, +, whitespace, quote
// sequence (a string literal split and joined with +).
func removeQuoteJoins(b []byte) []byte {
	isQuote := func(c byte) bool { return c == '"' || c == '\'' || c == '`' }
	var out []byte
	for i := 0; i < len(b); {
		if isQuote(b[i]) {
			j := i + 1
			j = skipSpace(b, j)
			if j < len(b) && b[j] == '+' {
				k := skipSpace(b, j+1)
				if k < len(b) && isQuote(b[k]) {
					i = k + 1
					continue
				}
			}
		}
		out = append(out, b[i])
		i++
	}
	return out
}

func skipSpace(b []byte, i int) int {
	for i < len(b) {
		r, n := utf8.DecodeRune(b[i:])
		if !isSpace(r) {
			break
		}
		i += n
	}
	return i
}
