// Package disclosure is the public, secret-free disclosure scan of this
// repository: it looks for credential and key material in the contents and
// names of tracked files and in commit messages and identities, using only
// patterns that may be published. It never prints what it finds: every hit
// names its rule and its place and shows the matched text's length only.
//
// The rules:
//
//   - credential: a full-length sga_ or sgk_ value of
//     internal/core/credential whose checksum verifies, at any position
//     (inside a longer run of base64url characters too); only the two
//     documented credential.Example values pass;
//   - private-key: a PEM private-key marker, or the armour of a PGP private
//     key; only the test-only key file testdata/keys/<TestOnlyKID>.pem
//     passes, and only while every private key in it is that key;
//   - aws-key-id, jwt and pk-live: an AWS access key id, a JWT-shaped token
//     and a live publishable-key prefix;
//   - canary: a candidate string (Tokenize) whose SHA-256 is on a canary
//     list given to the scanner, in contents, messages and file names;
//   - the path rules, over tracked file names: environment files other
//     than .env.example, key files (.pem outside testdata/keys, .p12, .pfx,
//     .jks, .keystore, .truststore, and the .snk strong-name key pairs of
//     .NET), agent instruction
//     files and agent settings directories (.claude/), Finder metadata,
//     installed dependencies, and build output (dist/ or the collector's
//     previous/ slot, except their .gitkeep). The secret rules and the canaries run
//     over names too, and a hit's place (DisplayPath) never shows a
//     credential, a key id, a JWT, a live key or a canary.
package disclosure

import (
	"bufio"
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/SignalGate/signalgate/internal/core/credential"
)

// The rule names a hit carries.
const (
	RuleCredential = "credential"
	RulePrivateKey = "private-key"
	RuleAWSKeyID   = "aws-key-id"
	RuleJWT        = "jwt"
	RulePKLive     = "pk-live"
	RuleCanary     = "canary"

	RulePathEnv         = "path-env"
	RulePathKeyFile     = "path-key-file"
	RulePathAgentFile   = "path-agent-file"
	RulePathFinder      = "path-finder-metadata"
	RulePathNodeModules = "path-node-modules"
	RulePathBuildOutput = "path-build-output"
)

// TestOnlyKID is the kid of the committed test-only envelope key
// (envelope.TestOnlyKID; a test keeps the two equal). Its file,
// testdata/keys/<kid>.pem, is the one place a private key may be.
const TestOnlyKID = "1cb2c0269a063adc"

// TestKeyPath is the one tracked path where a private-key marker passes.
const TestKeyPath = "testdata/keys/" + TestOnlyKID + ".pem"

// The publishable-key prefix is built from parts so that no source line of
// this repository holds it. A place masks the whole key: the prefix and
// the letters and digits after it.
var (
	pkLivePrefix = []byte("pk" + "_" + "live" + "_")
	rxPKLiveKey  = regexp.MustCompile(regexp.QuoteMeta(string(pkLivePrefix)) + `[A-Za-z0-9]*`)
)

// agentFileName is the coding agent's instruction file and agentDirName
// its settings directory, neither ever tracked (also built from parts).
var (
	agentFileName = "CLAUDE" + ".md"
	agentDirName  = "." + "claude"
)

var (
	// A PEM private key (RSA, EC, PKCS#8, OpenSSH, ...) and the armour of
	// a PGP private key (BEGIN PGP PRIVATE KEY BLOCK).
	rxPrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	rxAWSKeyID   = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	rxJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`)
)

// Hit is one finding. Its fields never hold the matched text.
type Hit struct {
	// Rule is the rule that matched.
	Rule string `json:"rule"`
	// Where is the place: a file path (with any secret in it masked), or
	// a commit message or identity.
	Where string `json:"where"`
	// Line and Col locate a content hit (1-based; 0 for a name, a binary
	// view or an identity).
	Line int `json:"line,omitempty"`
	Col  int `json:"col,omitempty"`
	// Shown describes the match: "<rule len=N>", or the name rule's
	// reason for a path hit.
	Shown string `json:"shown"`
}

// String formats a hit for the terminal.
func (h Hit) String() string {
	loc := h.Where
	if h.Line > 0 {
		loc = fmt.Sprintf("%s:%d:%d", h.Where, h.Line, h.Col)
	}
	return fmt.Sprintf("%-20s %s  %s", h.Rule, loc, h.Shown)
}

// Canaries maps the SHA-256 of a value that must never be committed to a
// neutral id printed with its hit.
type Canaries map[[sha256.Size]byte]string

// LoadCanaries reads a canary list: one lower-case hex SHA-256 per line,
// optionally followed by whitespace and an id; blank lines and lines
// starting with # are skipped. A line without an id gets "line <n>".
func LoadCanaries(r io.Reader) (Canaries, error) {
	out := Canaries{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		raw, err := hex.DecodeString(f[0])
		if err != nil || len(raw) != sha256.Size || f[0] != strings.ToLower(f[0]) {
			return nil, fmt.Errorf("canary line %d: not a lower-case hex SHA-256", n)
		}
		id := fmt.Sprintf("line %d", n)
		if len(f) > 1 {
			id = strings.Join(f[1:], " ")
		}
		var k [sha256.Size]byte
		copy(k[:], raw)
		out[k] = id
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Scanner applies the rules. Its zero value has no canaries.
type Scanner struct {
	Canaries Canaries
}

// Content scans one tracked file: its name and its bytes. A file with a
// NUL byte is scanned as bytes and as its UTF-16 and UTF-32 text runs.
// Every hit names the file as DisplayPath shows it.
func (s *Scanner) Content(path string, data []byte) []Hit {
	shown := s.DisplayPath(path)
	hits := s.Name(path)
	allowKey := path == TestKeyPath && onlyTestKeys(data)
	if bytes.IndexByte(data, 0) < 0 {
		return append(hits, s.text(shown, data, allowKey, true)...)
	}
	seen := map[string]bool{}
	for i, view := range binaryViews(data) {
		for _, h := range s.text(shown, view.text, allowKey, i == 0) {
			if i > 0 {
				h.Line, h.Col = 0, 0
			}
			h.Shown += " [binary: " + view.label + "]"
			if key := h.Rule + "\x00" + h.Shown; !seen[key] || i == 0 {
				seen[key] = true
				hits = append(hits, h)
			}
		}
	}
	return hits
}

// Text scans a commit message, an identity or another text that is not a
// file: the secret rules and the canaries, with no path allowance.
func (s *Scanner) Text(where string, data []byte) []Hit {
	return s.text(where, data, false, true)
}

// Identity scans one commit identity ("Name <email> <time> <tz>").
func (s *Scanner) Identity(where, ident string) []Hit {
	hits := s.text(where, []byte(ident), false, true)
	for i := range hits {
		hits[i].Line, hits[i].Col = 0, 0
	}
	return hits
}

func (s *Scanner) text(where string, data []byte, allowKey, locate bool) []Hit {
	var hits []Hit
	add := func(rule string, start int, shown string) {
		h := Hit{Rule: rule, Where: where, Shown: shown}
		if locate {
			h.Line, h.Col = position(data, start)
		}
		hits = append(hits, h)
	}
	for _, c := range credentialCandidates(data) {
		add(RuleCredential, c[0], mask(RuleCredential, c[1]-c[0]))
	}
	if !allowKey {
		for _, m := range rxPrivateKey.FindAllIndex(data, -1) {
			add(RulePrivateKey, m[0], mask(RulePrivateKey, m[1]-m[0]))
		}
	}
	for _, m := range rxAWSKeyID.FindAllIndex(data, -1) {
		add(RuleAWSKeyID, m[0], mask(RuleAWSKeyID, m[1]-m[0]))
	}
	for _, m := range rxJWT.FindAllIndex(data, -1) {
		add(RuleJWT, m[0], mask(RuleJWT, m[1]-m[0]))
	}
	for from := 0; ; {
		i := bytes.Index(data[from:], pkLivePrefix)
		if i < 0 {
			break
		}
		add(RulePKLive, from+i, mask(RulePKLive, len(pkLivePrefix)))
		from += i + len(pkLivePrefix)
	}
	for _, c := range s.canaryHits(Tokenize(data)) {
		add(RuleCanary, c.at, c.shown)
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Line != hits[j].Line {
			return hits[i].Line < hits[j].Line
		}
		return hits[i].Col < hits[j].Col
	})
	return hits
}

func mask(rule string, n int) string {
	return fmt.Sprintf("<%s len=%d>", rule, n)
}

// canaryHit is one source span of a token on the canary list.
type canaryHit struct {
	at, end int
	shown   string
}

// canaryHits are the spans of the tokens whose SHA-256 is on the canary
// list, each span once.
func (s *Scanner) canaryHits(tokens []Token) []canaryHit {
	if len(s.Canaries) == 0 {
		return nil
	}
	var out []canaryHit
	reported := map[[2]int]bool{}
	for _, t := range tokens {
		id, ok := s.Canaries[sha256.Sum256(t.Value)]
		if !ok {
			continue
		}
		for _, sp := range t.Spans {
			if reported[sp] {
				continue
			}
			reported[sp] = true
			out = append(out, canaryHit{sp[0], sp[1], fmt.Sprintf("<canary %s len=%d>", id, len(t.Value))})
		}
	}
	return out
}

// pathTokens are the candidate strings of a path: those of the whole path
// and those of each of its slash-separated parts (a base64 run would
// otherwise take in the directory before a value).
func pathTokens(path string) []Token {
	toks := Tokenize([]byte(path))
	at := 0
	for _, seg := range strings.Split(path, "/") {
		for _, t := range Tokenize([]byte(seg)) {
			for i := range t.Spans {
				t.Spans[i] = [2]int{t.Spans[i][0] + at, t.Spans[i][1] + at}
			}
			toks = append(toks, t)
		}
		at += len(seg) + 1
	}
	return toks
}

// position is the 1-based line and column (in characters) of offset.
func position(data []byte, offset int) (int, int) {
	line := 1 + bytes.Count(data[:offset], []byte("\n"))
	start := bytes.LastIndexByte(data[:offset], '\n') + 1
	return line, utf8.RuneCount(data[start:offset]) + 1
}

// credentialCandidates are the [start, end) spans of the full-length sga_
// and sgk_ values in data whose checksum verifies and which are not a
// documented example. Every position is tried, so a value inside a longer
// base64url run, or right after another prefix, is found.
func credentialCandidates(data []byte) [][2]int {
	var out [][2]int
	for i := 0; i+credential.Length <= len(data); i++ {
		if data[i] != 's' || data[i+1] != 'g' || (data[i+2] != 'a' && data[i+2] != 'k') || data[i+3] != '_' {
			continue
		}
		v := string(data[i : i+credential.Length])
		if IsCredential(v) {
			out = append(out, [2]int{i, i + credential.Length})
		}
	}
	return out
}

// IsCredential reports whether v is a full-length admin token or API key
// whose checksum verifies and that is not exactly one of the documented
// examples: a value credential.Check accepts, or one it refuses only as a
// placeholder or as the other kind's example body.
func IsCredential(v string) bool {
	k, ok := credential.KindOf(v)
	if !ok || len(v) != credential.Length {
		return false
	}
	err := credential.Check(k, v)
	switch {
	case err == nil:
		return true
	case errors.Is(err, credential.ErrExample):
		return v != credential.Example(k)
	}
	return false
}

// onlyTestKeys reports whether every private-key marker of data opens a
// PEM block holding the test-only key (an RSA key in PKCS#8 whose kid is
// TestOnlyKID).
func onlyTestKeys(data []byte) bool {
	markers := len(rxPrivateKey.FindAllIndex(data, -1))
	found := 0
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
			continue
		}
		key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return false
		}
		rk, ok := key.(*rsa.PrivateKey)
		if !ok {
			return false
		}
		spki, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
		if err != nil {
			return false
		}
		sum := sha256.Sum256(spki)
		if hex.EncodeToString(sum[:8]) != TestOnlyKID {
			return false
		}
		found++
	}
	return markers > 0 && found == markers
}

// Name applies the path rules, the secret rules and the canaries to a
// tracked path (slash-separated, relative to the repository root).
func (s *Scanner) Name(path string) []Hit {
	shown := s.DisplayPath(path)
	var hits []Hit
	add := func(rule, why string) {
		hits = append(hits, Hit{Rule: rule, Where: shown, Shown: why})
	}
	segs := strings.Split(path, "/")
	base := segs[len(segs)-1]
	if strings.HasPrefix(base, ".env") && base != ".env.example" {
		add(RulePathEnv, "an environment file (only .env.example is tracked)")
	}
	switch ext := strings.ToLower(extension(base)); ext {
	case ".pem":
		if !strings.HasPrefix(path, "testdata/keys/") {
			add(RulePathKeyFile, "a key file outside testdata/keys")
		}
	case ".p12", ".pfx", ".jks", ".keystore", ".truststore":
		add(RulePathKeyFile, "a key store file")
	case ".snk":
		add(RulePathKeyFile, "a strong-name key pair")
	}
	if base == agentFileName {
		add(RulePathAgentFile, "an agent instruction file")
	}
	if slices.Contains(segs, agentDirName) {
		add(RulePathAgentFile, "an agent settings directory (or a file of that name)")
	}
	if base == ".DS_Store" {
		add(RulePathFinder, "Finder metadata")
	}
	for i, seg := range segs {
		if seg == "node_modules" {
			add(RulePathNodeModules, "installed dependencies")
			break
		}
		if seg == "dist" && i < len(segs)-1 && strings.Join(segs[i+1:], "/") != ".gitkeep" {
			add(RulePathBuildOutput, "build output (only dist/.gitkeep is tracked)")
			break
		}
	}
	if rest, ok := strings.CutPrefix(path, "collector/browser/previous/"); ok && rest != ".gitkeep" {
		add(RulePathBuildOutput, "the release-filled collector slot (only previous/.gitkeep is tracked)")
	}
	for _, h := range s.secretsIn([]byte(path)) {
		add(h.Rule, "file name: "+h.Shown)
	}
	return hits
}

// secretsIn is the secret-shape and canary hits of a path, unlocated.
func (s *Scanner) secretsIn(data []byte) []Hit {
	var out []Hit
	for _, c := range credentialCandidates(data) {
		out = append(out, Hit{Rule: RuleCredential, Shown: mask(RuleCredential, c[1]-c[0])})
	}
	for _, rx := range []struct {
		rule string
		rx   *regexp.Regexp
	}{{RulePrivateKey, rxPrivateKey}, {RuleAWSKeyID, rxAWSKeyID}, {RuleJWT, rxJWT}} {
		for _, m := range rx.rx.FindAllIndex(data, -1) {
			out = append(out, Hit{Rule: rx.rule, Shown: mask(rx.rule, m[1]-m[0])})
		}
	}
	if bytes.Contains(data, pkLivePrefix) {
		out = append(out, Hit{Rule: RulePKLive, Shown: mask(RulePKLive, len(pkLivePrefix))})
	}
	for _, c := range s.canaryHits(pathTokens(string(data))) {
		out = append(out, Hit{Rule: RuleCanary, Shown: c.shown})
	}
	return out
}

func extension(base string) string {
	if i := strings.LastIndexByte(base, '.'); i >= 0 {
		return base[i:]
	}
	return ""
}

// DisplayPath is path as a hit prints it: every credential, AWS key id,
// JWT, live publishable key (its prefix and the letters and digits after
// it) and canary of the scanner's list in it replaced by its mask.
func (s *Scanner) DisplayPath(path string) string {
	data := []byte(path)
	var spans [][3]int // start, end, rule index
	for _, c := range credentialCandidates(data) {
		spans = append(spans, [3]int{c[0], c[1], 0})
	}
	for _, m := range rxAWSKeyID.FindAllIndex(data, -1) {
		spans = append(spans, [3]int{m[0], m[1], 1})
	}
	for _, m := range rxJWT.FindAllIndex(data, -1) {
		spans = append(spans, [3]int{m[0], m[1], 2})
	}
	for _, m := range rxPKLiveKey.FindAllIndex(data, -1) {
		spans = append(spans, [3]int{m[0], m[1], 3})
	}
	for _, c := range s.canaryHits(pathTokens(path)) {
		spans = append(spans, [3]int{c.at, c.end, 4})
	}
	if len(spans) == 0 {
		return path
	}
	rules := []string{RuleCredential, RuleAWSKeyID, RuleJWT, RulePKLive, RuleCanary}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var b strings.Builder
	pos := 0
	for i := 0; i < len(spans); {
		start, end, rule := spans[i][0], spans[i][1], spans[i][2]
		j := i + 1
		for j < len(spans) && spans[j][0] < end {
			end = max(end, spans[j][1])
			j++
		}
		if start < pos {
			start = pos
		}
		b.WriteString(path[pos:start])
		b.WriteString(mask(rules[rule], end-spans[i][0]))
		pos = end
		i = j
	}
	b.WriteString(path[pos:])
	return b.String()
}

// view is one text view of a binary file.
type view struct {
	label string
	text  []byte
}

// binaryViews are the bytes as they are and the file's UTF-16 and UTF-32
// runs of characters in U+0001..U+00FF, each run on its own line.
func binaryViews(data []byte) []view {
	out := []view{{"bytes", data}}
	var runs [][]byte
	for _, w := range []struct{ width, at int }{{2, 0}, {2, 1}, {4, 0}, {4, 3}} {
		runs = append(runs, wideRuns(data, w.width, w.at)...)
	}
	if len(runs) > 0 {
		out = append(out, view{"UTF-16/UTF-32 text runs", bytes.Join(runs, []byte("\n"))})
	}
	return out
}

// wideRuns finds runs of at least two code units of width bytes whose one
// non-zero byte is at offset at and whose other bytes are zero, at any
// alignment, and returns their characters.
func wideRuns(data []byte, width, at int) [][]byte {
	unit := func(i int) (byte, bool) {
		if i+width > len(data) {
			return 0, false
		}
		for k := 0; k < width; k++ {
			if k == at {
				if data[i+k] == 0 {
					return 0, false
				}
			} else if data[i+k] != 0 {
				return 0, false
			}
		}
		return data[i+at], true
	}
	var out [][]byte
	for i := 0; i+width <= len(data); {
		var run []byte
		j := i
		for {
			c, ok := unit(j)
			if !ok {
				break
			}
			run = append(run, c)
			j += width
		}
		if len(run) >= 2 {
			out = append(out, run)
			i = j
			continue
		}
		i++
	}
	return out
}
