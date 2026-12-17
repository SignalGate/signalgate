package admin

import (
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/fields"
)

// keyView is one key of GET /admin/v1/keys: its id and use, never key
// material.
type keyView struct {
	KID string `json:"kid"`
	// CreatedAt is the key file's time (the keyring's notion of when the
	// key was added); null for a retired key and for an in-memory key.
	CreatedAt *time.Time `json:"created_at"`
	// Newest is true for the key new collector configs name.
	Newest bool `json:"newest"`
	// Retired is true for a key that is no longer in the loaded keyring
	// but opened envelopes before (its use is still on record).
	Retired bool `json:"retired"`
	// LastOpenedAt is when the key last opened an envelope: the later of
	// this process's memory and the key_usage table (every server's
	// flushes); null when it never did.
	LastOpenedAt *time.Time `json:"last_opened_at"`
	// OpenedSinceBoot counts the envelopes it opened in this process.
	OpenedSinceBoot uint64 `json:"opened_since_boot"`
}

// keysData is the data of GET /admin/v1/keys. The list is not paginated: it
// holds the few keys of one keyring and is read from memory and one small
// table.
type keysData struct {
	Items []keyView `json:"items"`
}

// Keys is GET /admin/v1/keys: the loaded keyring, newest first, then the
// retired keys by kid, each with its last use (the in-memory use since boot
// merged with the key_usage table, which every server process flushes to).
// The retire guard of `signalgate keys retire` reads it.
func (h *Handler) Keys(c *gin.Context) {
	if !authorizeDeployment(c) {
		return
	}
	stored, err := h.deps.KeyUsage.List(c.Request.Context())
	if err != nil {
		internalError(c, "read the key usage", err)
		return
	}
	last := map[string]time.Time{}
	for _, u := range stored {
		last[u.KID] = u.LastOpenedAt
	}
	opened := map[string]uint64{}
	for _, u := range h.deps.Usage.Usage() {
		kid := u.KID.String()
		opened[kid] = u.Opened
		if u.Opened > 0 && u.LastOpened.After(last[kid]) {
			last[kid] = u.LastOpened
		}
	}
	lastOf := func(kid string) *time.Time {
		t, ok := last[kid]
		if !ok || t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}

	out := keysData{Items: []keyView{}}
	loaded := map[string]bool{}
	newest := h.deps.Keyring.Newest()
	for _, k := range h.deps.Keyring.Keys() {
		kid := k.KID.String()
		loaded[kid] = true
		v := keyView{KID: kid, Newest: k.KID == newest.KID, LastOpenedAt: lastOf(kid), OpenedSinceBoot: opened[kid]}
		if !k.Created.IsZero() {
			created := k.Created.UTC()
			v.CreatedAt = &created
		}
		out.Items = append(out.Items, v)
	}
	var retired []string
	for kid := range last {
		if !loaded[kid] {
			retired = append(retired, kid)
		}
	}
	sort.Strings(retired)
	for _, kid := range retired {
		out.Items = append(out.Items, keyView{KID: kid, Retired: true, LastOpenedAt: lastOf(kid), OpenedSinceBoot: opened[kid]})
	}
	ok(c, http.StatusOK, out)
}

// fieldsData is the data of GET /admin/v1/schema/fields.
type fieldsData struct {
	// Fields are the rows of the field table (name, type, column, minable,
	// range), the names flows may list and rules may test.
	Fields []fields.Field `json:"fields"`
	// RequestFields are the predicate fields the server takes from the
	// request, not from the collector; rules may test them, flows may not
	// mine them.
	RequestFields []string `json:"request_fields"`
}

// Fields is GET /admin/v1/schema/fields: the canonical field table, as
// internal/core/fields exports it.
func (h *Handler) Fields(c *gin.Context) {
	if !authorizeDeployment(c) {
		return
	}
	ok(c, http.StatusOK, fieldsData{Fields: fields.All(), RequestFields: fields.RequestFields()})
}
