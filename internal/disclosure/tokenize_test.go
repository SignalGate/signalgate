package disclosure

import (
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func tokenValues(text string) map[string][]string {
	out := map[string][]string{}
	for _, t := range Tokenize([]byte(text)) {
		out[t.Kind] = append(out[t.Kind], string(t.Value))
	}
	return out
}

// randomHex is a fresh lower-case hex probe of n bytes.
func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// TestTokenize_Kinds pins each kind of candidate string.
func TestTokenize_Kinds(t *testing.T) {
	cases := []struct {
		text, kind string
		want       []string
	}{
		{`x := "abc" + "def"`, "dq", []string{"abc", "def"}},
		{`x := "abc" + "def"`, "dq-join", []string{"abcdef"}},
		{"x := \"abc\"\n\t\"def\" + \"ghi\"", "dq-join", []string{"abcdefghi"}},
		{`x := "abc" ++ "def"`, "dq-join", nil},
		{`x := "a\"b" 'c\'d'`, "dq", []string{`a\"b`}},
		{`x := "a\"b" 'c\'d'`, "sq", []string{`c\'d`}},
		{"x := `raw\ntext`", "bq", []string{"raw\ntext"}},
		{"key=QUJDREVGR0hJSktMTU5PUA==;", "run", []string{"QUJDREVGR0hJSktMTU5PUA=="}},
		{"id DEADBEEF12 and xdeadbeef and deadbe and dead", "hexword", []string{"deadbeef12", "deadbe"}},
		{"uuid 0a1b2c3d-0000-4000-8000-000000000000", "hexword", []string{"0a1b2c3d", "000000000000"}},
		{"at 203.0.113.7:80 and 1.2.3.4.5 and 192.0.2.1. end", "ipv4", []string{"203.0.113.7", "192.0.2.1"}},
		{"ver 1.2.3.45678 and 999.1.1.1", "ipv4", []string{"999.1.1.1"}},
		{"acct 123456789012 and 1234567890123 and 12345678901", "digits", []string{"123456789012"}},
		{"\"QUJDREVGR0hJSktMTU5P\" +\n  \"UFFSU1RVVldYWVo=\"\nnext", "lines", []string{"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="}},
	}
	for _, c := range cases {
		got := tokenValues(c.text)[c.kind]
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: %s tokens %q, want %q", c.text, c.kind, got, c.want)
		}
	}
}

// TestTokenize_PEMBodies: a PEM body is one canonical token, written as a
// block, as escaped newlines in one literal, or as joined literals; a
// block without its END line, or with another label, gives none.
func TestTokenize_PEMBodies(t *testing.T) {
	body := "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo" + "wMTIzNDU2Nzg5"
	begin, end := "-----BEGIN "+"TEST BLOCK-----", "-----END "+"TEST BLOCK-----"
	for name, text := range map[string]string{
		"block":   begin + "\n" + body[:20] + "\n" + body[20:] + "\n" + end + "\n",
		"escaped": `"` + begin + `\n` + body[:20] + `\n` + body[20:] + `\n` + end + `\n"`,
		"joined":  `"` + begin + `\n" +` + "\n" + `"` + body[:20] + `" + "` + body[20:] + `\n" +` + "\n" + `"` + end + `"`,
	} {
		got := tokenValues(text)["pem"]
		if !slices.Equal(got, []string{body}) {
			t.Errorf("%s: pem tokens %q, want the body", name, got)
		}
	}
	if got := tokenValues(begin + "\n" + body + "\n")["pem"]; got != nil {
		t.Errorf("no END line: %q", got)
	}
	if got := tokenValues(begin + "\n" + body + "\n-----END OTHER-----\n")["pem"]; got != nil {
		t.Errorf("another label: %q", got)
	}
	if got := PEMCanonical([]byte("not base64 at all!")); got != nil {
		t.Errorf("PEMCanonical of non-base64 = %q", got)
	}
}

// TestTokenize_FindsAProbeInEveryForm: a value written as a literal, split
// across joined literals, in upper case as a hex word, or over two lines
// yields a token equal to it.
func TestTokenize_FindsAProbeInEveryForm(t *testing.T) {
	probe := randomHex(t, 16)
	forms := map[string]string{
		"double quotes": `secret := "` + probe + `"`,
		"single quotes": `secret = '` + probe + `'`,
		"backticks":     "x := `" + probe + "`",
		"joined":        `secret := "` + probe[:10] + `" + "` + probe[10:] + `"`,
		"upper case":    "SECRET=" + strings.ToUpper(probe) + "\n",
		"in a url":      "https://example.com/?k=" + probe + "&x=1",
		"two lines":     probe[:16] + probe[:4] + "\n" + probe[16:] + "\n",
	}
	for name, text := range forms {
		want := probe
		if name == "two lines" {
			want = probe[:16] + probe[:4] + probe[16:]
		}
		found := false
		for _, tok := range Tokenize([]byte(text)) {
			if string(tok.Value) == want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no token equals the probe", name)
		}
	}
}
