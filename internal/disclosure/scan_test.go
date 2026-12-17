package disclosure

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
)

const modulePath = "github.com/SignalGate/signalgate"

// repoRoot walks up from the working directory to the go.mod declaring
// modulePath (so the tests also run under -trimpath).
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(data))
			for sc.Scan() {
				if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "module" && f[1] == modulePath {
					return dir
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod declaring %s above the working directory", modulePath)
		}
		dir = parent
	}
}

// newCredential is a fresh, valid credential of kind k.
func newCredential(t *testing.T, k credential.Kind) string {
	t.Helper()
	v, err := credential.New(k)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// withChecksum is the credential of kind k for the given random bytes,
// with a valid checksum (Check may still refuse it as a placeholder).
func withChecksum(k credential.Kind, random []byte) string {
	raw := make([]byte, 36)
	copy(raw, random)
	binary.BigEndian.PutUint32(raw[32:], crc32.ChecksumIEEE(raw[:32]))
	return k.Prefix() + base64.RawURLEncoding.EncodeToString(raw)
}

// noLeak fails when any hit, printed, shows the secret or a middle part
// of it.
func noLeak(t *testing.T, hits []Hit, secret string) {
	t.Helper()
	for _, h := range hits {
		s := h.String()
		if strings.Contains(s, secret) || (len(secret) >= 20 && strings.Contains(s, secret[4:20])) {
			t.Errorf("a hit shows the secret (rule %s)", h.Rule)
		}
	}
}

func rules(hits []Hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.Rule)
	}
	return out
}

// describe lists the hits by rule and position only, so a failing test
// never prints a probe even when the masking under test is broken.
func describe(hits []Hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, fmt.Sprintf("%s@%d:%d", h.Rule, h.Line, h.Col))
	}
	return out
}

func hasRule(hits []Hit, rule string) bool {
	for _, h := range hits {
		if h.Rule == rule {
			return true
		}
	}
	return false
}

// TestTestOnlyKID_IsTheEnvelopeOne keeps the scanner's copy of the kid
// equal to the envelope package's.
func TestTestOnlyKID_IsTheEnvelopeOne(t *testing.T) {
	if TestOnlyKID != envelope.TestOnlyKID {
		t.Fatalf("TestOnlyKID = %s, envelope.TestOnlyKID = %s", TestOnlyKID, envelope.TestOnlyKID)
	}
	if _, err := os.Stat(filepath.Join(repoRoot(t), filepath.FromSlash(TestKeyPath))); err != nil {
		t.Fatalf("the test-only key file: %v", err)
	}
}

// TestCredential_EveryContextIsAMaskedHit: a valid sgk_ or sga_ value is a
// hit wherever it sits in a file, and no hit prints it.
func TestCredential_EveryContextIsAMaskedHit(t *testing.T) {
	s := &Scanner{}
	for _, k := range credential.Kinds() {
		v := newCredential(t, k)
		for name, text := range map[string]string{
			"alone":             v,
			"quoted":            `key := "` + v + `"`,
			"longer run":        v + "A",
			"after a prefix":    k.Prefix() + v,
			"after escaped nl":  `"x\n` + v + `"`,
			"after %3D":         "a=b%3D" + v,
			"joined by _":       "x_" + v + "_y",
			"joined by -":       "x-" + v + "-y",
			"markdown emphasis": "*" + v + "*",
			"in a url":          "http://example.com/?k=" + v,
		} {
			hits := s.Content("a/file.txt", []byte("line one\n"+text+"\n"))
			if len(hits) != 1 || hits[0].Rule != RuleCredential || hits[0].Line != 2 {
				t.Errorf("%s %s: hits %v, want one credential hit on line 2", k, name, rules(hits))
			}
			if len(hits) == 1 && hits[0].Shown != "<credential len=52>" {
				// Never the text itself: under a masking regression it is the probe.
				t.Errorf("%s %s: shown is not the mask (%d characters)", k, name, len(hits[0].Shown))
			}
			noLeak(t, hits, v)
		}
	}
}

// TestCredential_WhatIsClean: the documented examples, a wrong checksum,
// a truncated value and placeholders without a checksum are clean; a
// placeholder or the other kind's example body with a valid checksum is a
// hit.
func TestCredential_WhatIsClean(t *testing.T) {
	s := &Scanner{}
	v := newCredential(t, credential.APIKey)
	flipped := []byte(v)
	if flipped[10] == 'A' {
		flipped[10] = 'B'
	} else {
		flipped[10] = 'A'
	}
	exampleBody := strings.TrimPrefix(credential.Example(credential.APIKey), credential.APIKeyPrefix)
	clean := map[string]string{
		"admin example":     credential.Example(credential.AdminToken),
		"api key example":   credential.Example(credential.APIKey),
		"examples in text":  "use " + credential.Example(credential.APIKey) + " or " + credential.Example(credential.AdminToken) + ".",
		"wrong checksum":    string(flipped),
		"truncated":         v[:51],
		"placeholder":       "sgk_" + strings.Repeat("A", 48),
		"ellipsis":          "sgk_…",
		"other alphabet":    "sgk_" + strings.Repeat("!", 48),
		"another prefix":    "sgx_" + v[4:],
		"upper-case prefix": "SGK_" + v[4:],
	}
	for name, text := range clean {
		if hits := s.Content("f.md", []byte(text)); len(hits) != 0 {
			t.Errorf("%s: hits %v, want none", name, rules(hits))
		}
	}
	hit := map[string]string{
		"zero placeholder":         withChecksum(credential.APIKey, make([]byte, 32)),
		"example body, wrong kind": credential.AdminTokenPrefix + exampleBody,
	}
	for name, text := range hit {
		if hits := s.Content("f.md", []byte(text)); len(hits) != 1 || hits[0].Rule != RuleCredential {
			t.Errorf("%s: hits %v, want one credential hit", name, rules(hits))
		}
		if IsCredential(text) != true {
			t.Errorf("%s: IsCredential = false", name)
		}
	}
}

// testKeyPEM is a fresh PKCS#8 private key in PEM, made at test time.
func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// TestPrivateKey_OnlyTheTestKeyFilePasses: a PEM private key is a hit in
// any file but the test-only key's own, and there only while the file
// holds that key and nothing else.
func TestPrivateKey_OnlyTheTestKeyFilePasses(t *testing.T) {
	s := &Scanner{}
	committed, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(TestKeyPath)))
	if err != nil {
		t.Fatal(err)
	}
	fresh := testKeyPEM(t)
	cases := []struct {
		name, path string
		data       []byte
		hit        bool
	}{
		{"the test key in its file", TestKeyPath, committed, false},
		{"the test key elsewhere", "testdata/keys/copy.pem", committed, true},
		{"the test key in a text file", "docs/key.txt", committed, true},
		{"another key in the test key's file", TestKeyPath, fresh, true},
		{"the test key and another one", TestKeyPath, append(append([]byte{}, committed...), fresh...), true},
		{"a key in a Go string", "internal/x/x_test.go", []byte("const k = `" + string(fresh) + "`\n"), true},
		{"a marker alone", "notes.txt", []byte("-----BEGIN " + "RSA PRIVATE KEY-----\n"), true},
		{"a PGP private key", "keys/signing.asc", pgpArmour(t, "PRIVATE KEY BLOCK"), true},
		{"a PGP private key marker alone", "notes.txt", []byte("-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\n"), true},
		{"a PGP private key in the test key's file", TestKeyPath, pgpArmour(t, "PRIVATE KEY BLOCK"), true},
		{"the test key and a PGP private key", TestKeyPath, append(append([]byte{}, committed...), pgpArmour(t, "PRIVATE KEY BLOCK")...), true},
	}
	for _, c := range cases {
		hits := s.Content(c.path, c.data)
		if got := hasRule(hits, RulePrivateKey); got != c.hit {
			t.Errorf("%s: private-key hit %v, want %v (hits %v)", c.name, got, c.hit, rules(hits))
		}
	}
	pub := []byte("-----BEGIN " + "PUBLIC KEY-----\nMFkw\n-----END " + "PUBLIC KEY-----\n")
	if hits := s.Content("k.txt", pub); len(hits) != 0 {
		t.Errorf("a public key: hits %v", rules(hits))
	}
	// The PGP armour that holds no secret: a public key, a signature and a
	// message, and a private key's marker cut short.
	for _, kind := range []string{"PUBLIC KEY BLOCK", "SIGNATURE", "MESSAGE"} {
		if hits := s.Content("KEYS.asc", pgpArmour(t, kind)); len(hits) != 0 {
			t.Errorf("a PGP %s: hits %v", kind, rules(hits))
		}
	}
	for _, near := range []string{"-----BEGIN " + "PGP PRIVATE KEY BLOCKS-----", "-----BEGIN " + "PGP PRIVATE KEY BLK-----", "BEGIN " + "PGP PRIVATE KEY BLOCK"} {
		if hits := s.Content("notes.txt", []byte(near+"\n")); len(hits) != 0 {
			t.Errorf("%q: hits %v", near, rules(hits))
		}
	}
}

// pgpArmour is an ASCII-armoured PGP block of the given kind ("PRIVATE KEY
// BLOCK", "PUBLIC KEY BLOCK", ...) with a random body made at test time:
// the shape, not a key.
func pgpArmour(t *testing.T, kind string) []byte {
	t.Helper()
	body := make([]byte, 96)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(body)
	return []byte("-----BEGIN PGP " + kind + "-----\n\n" + b64[:64] + "\n" + b64[64:] + "\n=" + b64[:4] + "\n-----END PGP " + kind + "-----\n")
}

// TestShapes: an AWS key id, a JWT and the live publishable-key prefix,
// each made at test time, are masked hits.
func TestShapes(t *testing.T) {
	s := &Scanner{}
	upper := strings.ToUpper(randomHex(t, 8))
	aws := "AK" + "IA" + upper
	jwt := "ey" + "J" + base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))[3:] + "." + randomHex(t, 8) + "." + randomHex(t, 8)
	pk := "pk_" + "live_" + randomHex(t, 12)
	for _, c := range []struct{ rule, value string }{{RuleAWSKeyID, aws}, {RuleJWT, jwt}, {RulePKLive, pk}} {
		hits := s.Content("config.yaml", []byte("value: "+c.value+"\n"))
		if len(hits) != 1 || hits[0].Rule != c.rule {
			t.Errorf("%s: hits %v", c.rule, rules(hits))
		}
		noLeak(t, hits, c.value)
	}
	if hits := s.Content("x.txt", []byte("AK"+"IA"+upper[:15]+" pk_test_x eyJabc.def.")); len(hits) != 0 {
		t.Errorf("near misses: hits %v", rules(hits))
	}
}

// TestCanaries: a probe whose SHA-256 is on the canary list is a hit, in
// any form the tokenizer reads, with the list's id and no part of the
// value; without the list it is clean.
func TestCanaries(t *testing.T) {
	probe := randomHex(t, 20)
	sum := sha256.Sum256([]byte(probe))
	list, err := LoadCanaries(strings.NewReader("# canaries\n\n" + hex.EncodeToString(sum[:]) + "  probe one\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Scanner{Canaries: list}
	for name, text := range map[string]string{
		"literal":    `x := "` + probe + `"`,
		"joined":     `x := "` + probe[:7] + `" + "` + probe[7:] + `"`,
		"upper case": "X=" + strings.ToUpper(probe),
	} {
		hits := s.Content("x.go", []byte(text))
		if len(hits) == 0 || hits[0].Rule != RuleCanary || !strings.Contains(hits[0].Shown, "probe one") {
			t.Errorf("%s: hits %v", name, describe(hits))
		}
		noLeak(t, hits, probe)
		if msg := s.Text("commit message", []byte(text)); len(msg) == 0 {
			t.Errorf("%s: no hit in a message", name)
		}
	}
	if hits := (&Scanner{}).Content("x.go", []byte(`x := "`+probe+`"`)); len(hits) != 0 {
		t.Errorf("without the list: hits %v", rules(hits))
	}
	for name, bad := range map[string]string{
		"short":      "abcd\n",
		"upper case": strings.ToUpper(hex.EncodeToString(sum[:])) + "\n",
		"not hex":    strings.Repeat("z", 64) + "\n",
	} {
		if _, err := LoadCanaries(strings.NewReader(bad)); err == nil {
			t.Errorf("%s canary line: loaded", name)
		}
	}
}

// TestPathRules: the tracked names that are refused, and their near
// misses that pass.
func TestPathRules(t *testing.T) {
	s := &Scanner{}
	refused := map[string]string{
		".env":                            RulePathEnv,
		"deploy/.env.production":          RulePathEnv,
		".envrc":                          RulePathEnv,
		"server.pem":                      RulePathKeyFile,
		"keys/a.PEM":                      RulePathKeyFile,
		"testdata/keys/store.p12":         RulePathKeyFile,
		"certs/a.pfx":                     RulePathKeyFile,
		"a.jks":                           RulePathKeyFile,
		"release.keystore":                RulePathKeyFile,
		"clients/java/ca.TrustStore":      RulePathKeyFile,
		"Strong.snk":                      RulePathKeyFile,
		"clients/dotnet/keys/Signing.SNK": RulePathKeyFile,
		agentFileName:                     RulePathAgentFile,
		"sub/" + agentFileName:            RulePathAgentFile,
		agentDirName + "/settings.json":   RulePathAgentFile,
		"clients/java/" + agentDirName + "/settings.local.json": RulePathAgentFile,
		"a/" + agentDirName + "/b/c.md":                         RulePathAgentFile,
		agentDirName:                                            RulePathAgentFile,
		".DS_Store":                                             RulePathFinder,
		"collector/browser/dist/.DS_Store":                      RulePathFinder,
		"node_modules/x/index.js":                               RulePathNodeModules,
		"clients/node/node_modules/a":                           RulePathNodeModules,
		"collector/browser/dist/index.js":                       RulePathBuildOutput,
		"dist/sub/.gitkeep":                                     RulePathBuildOutput,
		"collector/browser/previous/0.1.js":                     RulePathBuildOutput,
		"collector/browser/previous/.x":                         RulePathBuildOutput,
	}
	for path, rule := range refused {
		if hits := s.Name(path); !hasRule(hits, rule) {
			t.Errorf("%s: hits %v, want %s", path, rules(hits), rule)
		}
	}
	for _, path := range []string{
		".env.example", "deploy/.env.example", "testdata/keys/" + TestOnlyKID + ".pem", "testdata/keys/other.pem",
		"collector/browser/dist/.gitkeep", "dist/.gitkeep", "collector/browser/previous/.gitkeep", "docs/CLAUDE.txt",
		"internal/dist.go", "distribution/a.txt", "env.go", "README.md",
		// near misses of the key-file and agent rules
		"docs/snk.md", "a.snk.txt", "snk", "keys.snkx", "claude/x.md", "x.claude/y", agentDirName + ".json",
		agentDirName + "x/y", "a/_" + agentDirName + "/b",
	} {
		if hits := s.Name(path); len(hits) != 0 {
			t.Errorf("%s: hits %v, want none", path, rules(hits))
		}
	}
}

// TestNames_SecretsAreMaskedEverywhere: a credential, a canary or a live
// publishable key in a file name is a hit, and no hit of that file, of
// its name or its content, prints it.
func TestNames_SecretsAreMaskedEverywhere(t *testing.T) {
	v := newCredential(t, credential.AdminToken)
	canary := randomHex(t, 20)
	sum := sha256.Sum256([]byte(canary))
	list, err := LoadCanaries(strings.NewReader(hex.EncodeToString(sum[:]) + " name probe\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Scanner{Canaries: list}
	live := "pk_" + "live_" + randomHex(t, 12)
	aws := "aws " + "AK" + "IA" + strings.ToUpper(randomHex(t, 8)) + "\n"
	cases := []struct {
		name, path, secret, rule, where string
	}{
		{"credential", "notes/" + v + ".txt", v, RuleCredential, "notes/<credential len=52>.txt"},
		{"canary", "cfg/" + canary + ".txt", canary, RuleCanary, "cfg/<canary len=40>.txt"},
		{"upper-case canary", "cfg/" + strings.ToUpper(canary) + ".txt", strings.ToUpper(canary), RuleCanary, "cfg/<canary len=40>.txt"},
		{"canary as a directory", "x/" + canary + "/a.txt", canary, RuleCanary, "x/<canary len=40>/a.txt"},
		{"live key", "cfg/" + live + ".json", live, RulePKLive, "cfg/<pk-live len=32>.json"},
	}
	for _, c := range cases {
		hits := s.Content(c.path, []byte(aws))
		if !hasRule(hits, c.rule) || !hasRule(hits, RuleAWSKeyID) {
			t.Errorf("%s: hits %v, want the name's %s and the content's key id", c.name, rules(hits), c.rule)
		}
		for _, h := range hits {
			if h.Where != c.where {
				t.Errorf("%s: a %s hit does not name the file with its secret masked (place of %d characters)", c.name, h.Rule, len(h.Where))
			}
		}
		noLeak(t, hits, c.secret)
		noLeak(t, hits, c.secret[len(c.secret)-12:])
		if got := s.DisplayPath(c.path); got != c.where {
			t.Errorf("%s: DisplayPath is not %s (%d characters)", c.name, c.where, len(got))
		}
	}
	if hits := (&Scanner{}).Name("cfg/" + canary + ".txt"); len(hits) != 0 {
		t.Errorf("a canary name without the list: hits %v", rules(hits))
	}
	if got := s.DisplayPath("a/" + v + v + "/b"); got != "a/<credential len=104>/b" && got != "a/<credential len=52><credential len=52>/b" {
		t.Error("DisplayPath does not mask two adjacent values")
	}
}

// TestBinary_WideRunsAreScanned: a credential written as UTF-16 inside a
// binary file is a hit.
func TestBinary_WideRunsAreScanned(t *testing.T) {
	s := &Scanner{}
	v := newCredential(t, credential.APIKey)
	var wide []byte
	for _, u := range utf16.Encode([]rune(v)) {
		wide = binary.LittleEndian.AppendUint16(wide, u)
	}
	data := append(append([]byte{0, 1, 2, 0}, wide...), 0, 0)
	hits := s.Content("blob.bin", data)
	if len(hits) != 1 || hits[0].Rule != RuleCredential || !strings.Contains(hits[0].Shown, "binary") {
		t.Errorf("hits %v, want one credential hit from the text runs", describe(hits))
	}
	noLeak(t, hits, v)
	plain := append([]byte{0, 0}, []byte(v)...)
	if hits := s.Content("blob.bin", plain); len(hits) != 1 {
		t.Errorf("an ASCII value in a binary file: hits %v", rules(hits))
	}
}

// TestCleanCorpus: every committed input under testdata/disclosure is
// clean (the near misses), and none holds a canary-shaped value (a 64-hex
// string): probes that must hit are made at test time.
func TestCleanCorpus(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "testdata", "disclosure")
	s := &Scanner{}
	sha := regexp.MustCompile(`(?i)[0-9a-f]{64}`)
	files := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files++
		rel, err := filepath.Rel(repoRoot(t), p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if hits := s.Content(filepath.ToSlash(rel), data); len(hits) != 0 {
			t.Errorf("%s: hits %v", rel, rules(hits))
		}
		if sha.Match(data) {
			t.Errorf("%s holds a 64-hex value; canaries and their probes are never committed", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("testdata/disclosure holds no file")
	}
}
