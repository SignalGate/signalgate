package envelope

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/SignalGate/signalgate/internal/core/collectorconfig"
)

// NonceLength is the length of the nonces Seal draws (the collector's).
const NonceLength = 16

// nonceAlphabet is the character set of drawn nonces, [A-Za-z0-9].
const nonceAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// nonceAcceptBelow is the largest multiple of 62 that fits in a byte
// (4*62 = 248). Random bytes >= 248 are skipped so every symbol keeps
// exactly the same probability (no modulo bias).
const nonceAcceptBelow = 256 - 256%len(nonceAlphabet)

// SealOptions tune one Seal.
type SealOptions struct {
	// Raw writes the inner JSON as raw UTF-8 instead of gzip (the body of
	// a browser without CompressionStream).
	Raw bool
	// TS is the inner timestamp in Unix milliseconds; 0 means now.
	TS int64
	// Nonce is the inner nonce (NoncePattern); "" means a fresh one of
	// NonceLength characters.
	Nonce string
}

// Sealer seals sgo1 envelopes with the public key of a collector config,
// the way the browser collector does. It never needs a private key, and
// it produces sgo1 only.
type Sealer struct {
	config collectorconfig.Config
	pub    *rsa.PublicKey
	rand   io.Reader
	now    func() time.Time
}

// NewSealer returns a sealer for a collector config string (sgc1_…); the
// error of a bad config wraps collectorconfig.ErrMalformed.
func NewSealer(config string) (*Sealer, error) {
	c, err := collectorconfig.Decode(config)
	if err != nil {
		return nil, err
	}
	return NewSealerFor(c)
}

// NewSealerFor returns a sealer for a decoded collector config.
func NewSealerFor(c collectorconfig.Config) (*Sealer, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	pub, err := c.PublicKey()
	if err != nil {
		return nil, err
	}
	return &Sealer{config: c, pub: pub, rand: rand.Reader, now: time.Now}, nil
}

// Config returns the collector config the sealer seals for.
func (s *Sealer) Config() collectorconfig.Config { return s.config }

// Seal seals the fingerprint fp for the config's key and collector_id.
// fp is a JSON object: a json.RawMessage or []byte holding one, or any
// value encoding/json marshals to one (a map of field names to values);
// nil is the empty object. Seal does not check the names or the types (the
// opener drops or refuses them; DecodeFields applies the same checks).
func (s *Sealer) Seal(fp any, opts SealOptions) (string, error) {
	fpJSON, err := objectJSON(fp)
	if err != nil {
		return "", err
	}
	ts := opts.TS
	if ts == 0 {
		ts = s.now().UnixMilli()
	}
	if ts < 0 {
		return "", errors.New("seal: ts must be Unix milliseconds >= 0")
	}
	nonce := opts.Nonce
	if nonce == "" {
		if nonce, err = drawNonce(s.rand); err != nil {
			return "", fmt.Errorf("seal: draw a nonce: %w", err)
		}
	} else if !NoncePattern.MatchString(nonce) {
		return "", fmt.Errorf("seal: the nonce must match %s", NoncePattern)
	}
	inner, err := MarshalInner(s.config.CollectorID, ts, nonce, fpJSON)
	if err != nil {
		return "", err
	}
	return s.sealInner(inner, opts.Raw)
}

// sealInner seals an exact inner JSON text (gzip unless raw).
func (s *Sealer) sealInner(inner []byte, raw bool) (string, error) {
	if len(inner) > MaxInnerLength {
		return "", fmt.Errorf("seal: the inner JSON is %d bytes, at most %d are opened", len(inner), MaxInnerLength)
	}
	body := inner
	if !raw {
		var err error
		if body, err = gzipBody(inner); err != nil {
			return "", err
		}
	}
	blob, err := sealBlob(s.pub, s.config.KID, body, s.rand)
	if err != nil {
		return "", err
	}
	out := Tag + base64.RawURLEncoding.EncodeToString(blob)
	if len(out) > MaxEnvelopeLength {
		return "", fmt.Errorf("seal: the envelope is %d bytes, at most %d are opened", len(out), MaxEnvelopeLength)
	}
	return out, nil
}

// MarshalInner writes the inner JSON {"cid", "ts", "nonce", "fp"} in that
// order, compact; fp must be a JSON object.
func MarshalInner(cid string, ts int64, nonce string, fp json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		CID   string          `json:"cid"`
		TS    int64           `json:"ts"`
		Nonce string          `json:"nonce"`
		FP    json.RawMessage `json:"fp"`
	}{cid, ts, nonce, fp}); err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// objectJSON returns fp as JSON text, refusing anything but an object.
func objectJSON(fp any) (json.RawMessage, error) {
	var raw []byte
	switch v := fp.(type) {
	case nil:
		return json.RawMessage(`{}`), nil
	case json.RawMessage:
		raw = v
	case []byte:
		raw = v
	default:
		b, err := json.Marshal(fp)
		if err != nil {
			return nil, fmt.Errorf("seal: fp: %w", err)
		}
		raw = b
	}
	if !json.Valid(raw) {
		return nil, errors.New("seal: fp is not valid JSON")
	}
	if t := bytes.TrimLeft(raw, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return nil, errors.New("seal: fp must be a JSON object")
	}
	return raw, nil
}

// gzipBody compresses the inner JSON (the collector's CompressionStream
// form; the server reads any gzip stream).
func gzipBody(inner []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(inner); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// sealBlob encrypts body for pub: a fresh AES-256 key and IV from rnd, the
// key wrapped with RSA-OAEP-SHA256, the body sealed with AES-256-GCM and
// the AAD of kid. It returns kid ‖ IV ‖ wrapped key ‖ ciphertext ‖ tag.
func sealBlob(pub *rsa.PublicKey, kid KID, body []byte, rnd io.Reader) ([]byte, error) {
	aesKey := make([]byte, aesKeyLength)
	if _, err := io.ReadFull(rnd, aesKey); err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	iv := make([]byte, IVLength)
	if _, err := io.ReadFull(rnd, iv); err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rnd, pub, aesKey, nil)
	if err != nil {
		return nil, fmt.Errorf("seal: RSA-OAEP: %w", err)
	}
	if len(wrapped) != WrappedKeyLength {
		return nil, fmt.Errorf("seal: the wrapped key is %d bytes, want %d", len(wrapped), WrappedKeyLength)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	out := make([]byte, 0, HeaderLength+len(body)+TagLength)
	out = append(out, kid[:]...)
	out = append(out, iv...)
	out = append(out, wrapped...)
	return gcm.Seal(out, iv, body, aad(kid)), nil
}

// drawNonce draws NonceLength symbols of nonceAlphabet from r by rejection
// sampling: a byte b is used only when b < nonceAcceptBelow and then maps
// to alphabet[b % 62], so each symbol is exactly equally likely.
func drawNonce(r io.Reader) (string, error) {
	out := make([]byte, 0, NonceLength)
	buf := make([]byte, 2*NonceLength) // 8/256 rejection rate: one read almost always suffices
	for len(out) < NonceLength {
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= nonceAcceptBelow {
				continue
			}
			out = append(out, nonceAlphabet[int(b)%len(nonceAlphabet)])
			if len(out) == NonceLength {
				break
			}
		}
	}
	return string(out), nil
}
