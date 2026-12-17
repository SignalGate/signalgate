package signalgate

import (
	"crypto/rand"
	"fmt"
)

// newRequestID returns a random UUID version 4 (RFC 4122, section 4.4) from
// crypto/rand: the fresh X-Request-Id of every attempt (36 characters of
// [0-9a-f-], inside the 1 to 64 characters of [A-Za-z0-9._-] the server
// keeps). Hand-rolled to keep the client dependency-free.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is unrecoverable on every supported platform.
		panic("signalgate: crypto/rand unavailable: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
