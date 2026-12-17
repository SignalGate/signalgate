package credential

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
)

// independent builds a credential from its parts the way the format is
// documented, without encode: prefix + base64url(random || CRC32-IEEE
// big-endian).
func independent(prefix string, random []byte) string {
	raw := make([]byte, 0, 36)
	raw = append(raw, random...)
	raw = binary.BigEndian.AppendUint32(raw, crc32.ChecksumIEEE(random))
	return prefix + base64.RawURLEncoding.EncodeToString(raw)
}

// counting returns 32 bytes start, start+1, … (never all equal).
func counting(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestKinds(t *testing.T) {
	for k, want := range map[Kind][3]string{
		AdminToken: {"sga_", "admin token", `^sga_[A-Za-z0-9_-]{48}$`},
		APIKey:     {"sgk_", "API key", `^sgk_[A-Za-z0-9_-]{48}$`},
	} {
		if k.Prefix() != want[0] || k.String() != want[1] || k.Pattern() != want[2] || !k.Valid() {
			t.Errorf("kind %d: prefix %q, name %q, pattern %q, valid %v; want %v", int(k), k.Prefix(), k.String(), k.Pattern(), k.Valid(), want)
		}
	}
	if Kind(0).Valid() || Kind(3).Valid() || Kind(0).Prefix() != "" {
		t.Error("an unknown kind is valid or has a prefix")
	}
	if len(Kinds()) != 2 || Kinds()[0] != AdminToken || Kinds()[1] != APIKey {
		t.Errorf("Kinds() = %v", Kinds())
	}
	if Length != 52 || BodyLength != 48 || base64.RawURLEncoding.EncodedLen(RandomBytes+ChecksumBytes) != BodyLength {
		t.Errorf("Length %d, BodyLength %d: 36 bytes are %d base64url characters", Length, BodyLength, base64.RawURLEncoding.EncodedLen(36))
	}
}

// TestNew_Format: a fresh value of each kind matches its pattern and the
// shared Pattern, is prefix + base64url(32 random bytes || their CRC32-IEEE
// big-endian), passes Check, and does not repeat.
func TestNew_Format(t *testing.T) {
	shared := regexp.MustCompile(Pattern)
	for _, k := range Kinds() {
		own := regexp.MustCompile(k.Pattern())
		seen := map[string]bool{}
		for i := 0; i < 200; i++ {
			s, err := New(k)
			if err != nil {
				t.Fatalf("New(%s): %v", k, err)
			}
			if len(s) != Length || !own.MatchString(s) || !shared.MatchString(s) {
				t.Fatalf("New(%s) = %q does not match %s and %s", k, s, k.Pattern(), Pattern)
			}
			raw, err := base64.RawURLEncoding.Strict().DecodeString(s[4:])
			if err != nil || len(raw) != 36 {
				t.Fatalf("body decodes to %d bytes (%v), want 36", len(raw), err)
			}
			if got, want := binary.BigEndian.Uint32(raw[32:]), crc32.ChecksumIEEE(raw[:32]); got != want {
				t.Fatalf("checksum %08x, want CRC32-IEEE %08x", got, want)
			}
			if s != independent(k.Prefix(), raw[:32]) {
				t.Fatalf("value differs from the documented construction")
			}
			if err := Check(k, s); err != nil {
				t.Fatalf("Check(New) = %v", err)
			}
			if seen[s] {
				t.Fatalf("New(%s) repeated after %d draws", k, i)
			}
			seen[s] = true
		}
	}
}

func TestNewFrom(t *testing.T) {
	random := counting(7)
	for _, k := range Kinds() {
		s, err := NewFrom(k, bytes.NewReader(random))
		if err != nil {
			t.Fatal(err)
		}
		if s != independent(k.Prefix(), random) {
			t.Errorf("NewFrom(%s) = %q, want %q", k, s, independent(k.Prefix(), random))
		}
	}
	// The same bytes give the two kinds the same body.
	a, _ := NewFrom(AdminToken, bytes.NewReader(random))
	b, _ := NewFrom(APIKey, bytes.NewReader(random))
	if a[4:] != b[4:] {
		t.Error("the body depends on the kind")
	}

	if _, err := NewFrom(APIKey, bytes.NewReader(random[:31])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short reader: %v, want io.ErrUnexpectedEOF", err)
	}
	broken := errors.New("broken source")
	if _, err := NewFrom(APIKey, iotest.ErrReader(broken)); !errors.Is(err, broken) {
		t.Errorf("failing reader: %v, want its error", err)
	}
	for _, fill := range []byte{0x00, 0xff, 0x41} {
		if s, err := NewFrom(AdminToken, bytes.NewReader(bytes.Repeat([]byte{fill}, 32))); !errors.Is(err, ErrExample) {
			t.Errorf("NewFrom with 32 bytes of %#x = (%q, %v), want ErrExample", fill, s, err)
		}
	}
	// A source that returns an example's random bytes gets no value either.
	for _, k := range Kinds() {
		raw, _ := base64.RawURLEncoding.DecodeString(Example(k)[4:])
		if s, err := NewFrom(k, bytes.NewReader(raw[:32])); !errors.Is(err, ErrExample) {
			t.Errorf("NewFrom(%s, the example's bytes) = (%q, %v), want ErrExample", k, s, err)
		}
	}
	if _, err := NewFrom(Kind(9), bytes.NewReader(random)); err == nil {
		t.Error("NewFrom accepted an unknown kind")
	}
}

// TestCheck_Shape: values without the shape of the kind are ErrFormat.
func TestCheck_Shape(t *testing.T) {
	good := independent("sgk_", counting(1))
	body := good[4:]
	for name, s := range map[string]string{
		"empty":                 "",
		"prefix only":           "sgk_",
		"no prefix":             body,
		"pk_ prefix":            "pk_" + body,
		"upper-case prefix":     "SGK_" + body,
		"another prefix":        "sgx_" + body,
		"bearer scheme kept":    "Bearer " + good,
		"one character short":   good[:len(good)-1],
		"one character long":    good + "A",
		"interim 43-char form":  "sgk_" + base64.RawURLEncoding.EncodeToString(counting(1)),
		"padding":               good[:len(good)-1] + "=",
		"standard alphabet +":   "sgk_+" + body[1:],
		"standard alphabet /":   "sgk_/" + body[1:],
		"space inside":          "sgk_ " + body[1:],
		"trailing newline":      good + "\n",
		"leading space":         " " + good,
		"non-ASCII":             "sgk_é" + body[2:],
		"NUL":                   "sgk_\x00" + body[1:],
		"all dashes, no checks": "sgk_" + strings.Repeat("-", 43),
	} {
		t.Run(name, func(t *testing.T) {
			err := Check(APIKey, s)
			if !errors.Is(err, ErrFormat) {
				t.Errorf("Check = %v, want ErrFormat", err)
			}
		})
	}
	if err := Check(Kind(0), good); !errors.Is(err, ErrFormat) {
		t.Errorf("unknown kind: %v, want ErrFormat", err)
	}
}

// TestCheck_EverySingleCharacterChangeFailsTheChecksum: CRC32 detects every
// burst of up to 32 bits, so changing any one character of the body (6
// bits) or swapping two different neighbours (12 bits) is ErrChecksum.
func TestCheck_EverySingleCharacterChangeFailsTheChecksum(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for _, k := range Kinds() {
		good := independent(k.Prefix(), counting(40))
		if err := Check(k, good); err != nil {
			t.Fatalf("Check(good) = %v", err)
		}
		for i := 4; i < len(good); i++ {
			for j := 0; j < len(alphabet); j++ {
				if alphabet[j] == good[i] {
					continue
				}
				bad := good[:i] + alphabet[j:j+1] + good[i+1:]
				if err := Check(k, bad); !errors.Is(err, ErrChecksum) {
					t.Fatalf("%s: position %d changed to %q: %v, want ErrChecksum", k, i, alphabet[j], err)
				}
			}
			if i+1 < len(good) && good[i] != good[i+1] {
				swapped := good[:i] + good[i+1:i+2] + good[i:i+1] + good[i+2:]
				if err := Check(k, swapped); !errors.Is(err, ErrChecksum) {
					t.Fatalf("%s: positions %d and %d swapped: %v, want ErrChecksum", k, i, i+1, err)
				}
			}
		}
	}
}

// TestCheck_WrongKind: a valid value of the other kind is ErrWrongKind, so
// the message can say which credential was pasted.
func TestCheck_WrongKind(t *testing.T) {
	admin := independent("sga_", counting(3))
	key := independent("sgk_", counting(3))
	if err := Check(APIKey, admin); !errors.Is(err, ErrWrongKind) || !strings.Contains(err.Error(), "admin token") {
		t.Errorf("Check(APIKey, admin token) = %v, want ErrWrongKind naming the admin token", err)
	}
	if err := Check(AdminToken, key); !errors.Is(err, ErrWrongKind) || !strings.Contains(err.Error(), "API key") {
		t.Errorf("Check(AdminToken, API key) = %v, want ErrWrongKind naming the API key", err)
	}
	// A malformed value of the other kind is only malformed.
	if err := Check(APIKey, admin[:len(admin)-1]); !errors.Is(err, ErrFormat) {
		t.Errorf("Check(APIKey, truncated admin token) = %v, want ErrFormat", err)
	}
}

// TestExamples pins the documented example values: each has a valid
// checksum and a body starting with EXAMPLE-, and Check refuses it under
// either prefix.
func TestExamples(t *testing.T) {
	want := map[Kind]string{
		AdminToken: "sga_EXAMPLE-admin-token-not-a-secret-EXAMPLE--CTmPjQ",
		APIKey:     "sgk_EXAMPLE-api-key-not-a-secret-EXAMPLE------ASomUz",
	}
	for _, k := range Kinds() {
		ex := Example(k)
		if ex != want[k] {
			t.Errorf("Example(%s) = %q, want %q (the documentation shows this value)", k, ex, want[k])
		}
		if !regexp.MustCompile(k.Pattern()).MatchString(ex) || !strings.HasPrefix(ex[4:], "EXAMPLE-") {
			t.Errorf("Example(%s) = %q is not a full-length value starting with EXAMPLE-", k, ex)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(ex[4:])
		if err != nil || independent(k.Prefix(), raw[:32]) != ex {
			t.Errorf("Example(%s) does not carry a valid checksum", k)
		}
		for _, other := range Kinds() {
			s := other.Prefix() + ex[4:]
			if err := Check(other, s); !errors.Is(err, ErrExample) {
				t.Errorf("Check(%s, example body of %s) = %v, want ErrExample", other, k, err)
			}
		}
	}
	if Example(Kind(0)) != "" {
		t.Error("an unknown kind has an example")
	}
}

// TestCheck_Placeholders: 32 identical random bytes with a valid checksum
// are refused as a placeholder.
func TestCheck_Placeholders(t *testing.T) {
	for _, fill := range []byte{0x00, 0xff, 0x41} {
		for _, k := range Kinds() {
			s := independent(k.Prefix(), bytes.Repeat([]byte{fill}, 32))
			if err := Check(k, s); !errors.Is(err, ErrExample) {
				t.Errorf("Check(%s, 32 x %#x) = %v, want ErrExample", k, fill, err)
			}
		}
	}
	// One differing byte is enough to be a credential.
	b := bytes.Repeat([]byte{0}, 32)
	b[31] = 1
	if err := Check(APIKey, independent("sgk_", b)); err != nil {
		t.Errorf("Check(almost all zero) = %v, want nil", err)
	}
}

// TestCheck_ErrorsNeverContainTheValue: a refusal can be logged without
// leaking what was sent.
func TestCheck_ErrorsNeverContainTheValue(t *testing.T) {
	good := independent("sgk_", counting(9))
	for _, s := range []string{
		good[:len(good)-1] + "x", good[:len(good)-2], good + "AA", "pk_" + good[4:], independent("sga_", counting(9)),
		Example(APIKey), independent("sgk_", bytes.Repeat([]byte{0}, 32)),
	} {
		err := Check(APIKey, s)
		if err == nil {
			t.Fatalf("Check accepted %q", s)
		}
		if body := s[4:]; strings.Contains(err.Error(), body[:12]) {
			t.Errorf("error %q contains the value", err)
		}
	}
}

func TestValid(t *testing.T) {
	good := independent("sga_", counting(5))
	if !Valid(AdminToken, good) || Valid(APIKey, good) || Valid(AdminToken, good[:51]) {
		t.Error("Valid disagrees with Check")
	}
}

func TestKindOf(t *testing.T) {
	for s, want := range map[string]Kind{"sga_x": AdminToken, "sgk_": APIKey, independent("sgk_", counting(0)): APIKey} {
		if k, ok := KindOf(s); !ok || k != want {
			t.Errorf("KindOf(%.8q) = (%v, %v), want %v", s, k, ok, want)
		}
	}
	for _, s := range []string{"", "sg", "sgc1_x", "pk_x", "SGA_x"} {
		if _, ok := KindOf(s); ok {
			t.Errorf("KindOf(%q) claims a kind", s)
		}
	}
}

func TestEqual(t *testing.T) {
	a := independent("sga_", counting(1))
	b := independent("sga_", counting(2))
	if !Equal(a, a) || !Equal(a, strings.Clone(a)) {
		t.Error("Equal(a, a) = false")
	}
	for _, other := range []string{b, a[:51], a + "A", "", strings.ToUpper(a)} {
		if Equal(a, other) {
			t.Errorf("Equal(a, %.8q…) = true", other)
		}
	}
	if !Equal("", "") {
		t.Error(`Equal("", "") = false`)
	}
}

func TestDisplayPrefix(t *testing.T) {
	s := independent("sgk_", counting(1))
	if got := DisplayPrefix(s); got != s[:12] || len(got) != DisplayPrefixLength || !strings.HasPrefix(got, "sgk_") {
		t.Errorf("DisplayPrefix = %q, want the first 12 characters", got)
	}
	if DisplayPrefix("sgk_") != "sgk_" {
		t.Error("DisplayPrefix of a short value is not the value")
	}
}

// TestHash: the stored form is the lower-case hex SHA-256 of the whole
// value, the shape the api_keys.key_hash CHECK accepts; the digest of the
// empty string pins the algorithm.
func TestHash(t *testing.T) {
	if got := Hash(""); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("Hash(\"\") = %s, want the SHA-256 of the empty string", got)
	}
	s := independent("sgk_", counting(3))
	h := Hash(s)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(h) {
		t.Errorf("Hash = %q, want 64 lower-case hex characters", h)
	}
	if Hash(s) != h || Hash(s+"A") == h {
		t.Error("Hash is not a function of the whole value")
	}
}

// FuzzCheck: Check never panics, and a value it accepts matches the
// pattern of its kind and is exactly the documented construction of its
// decoded random bytes.
func FuzzCheck(f *testing.F) {
	for _, s := range []string{
		"", "sgk_", Example(APIKey), Example(AdminToken), independent("sgk_", counting(1)), independent("sga_", counting(2)),
		"pk_" + strings.Repeat("A", 48), "sgk_" + strings.Repeat("A", 48),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, k := range Kinds() {
			if Check(k, s) != nil {
				continue
			}
			if !regexp.MustCompile(k.Pattern()).MatchString(s) {
				t.Fatalf("Check(%s) accepted %q, which does not match %s", k, s, k.Pattern())
			}
			raw, err := base64.RawURLEncoding.Strict().DecodeString(s[4:])
			if err != nil || independent(k.Prefix(), raw[:32]) != s {
				t.Fatalf("Check(%s) accepted %q, which is not the documented construction", k, s)
			}
		}
	})
}
