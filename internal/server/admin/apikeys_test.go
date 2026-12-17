package admin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/server/middleware"
)

// apiKeyPattern is the documented key format.
var apiKeyPattern = regexp.MustCompile(`^sgk_[A-Za-z0-9_-]{48}$`)

// hashOf is the stored hash of a raw key, written out independently of
// credential.Hash.
func hashOf(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// createKey creates a key for tenant through the route and returns the
// answer's data.
func createKey(t *testing.T, h *harness, tenantID, body string) createdAPIKey {
	t.Helper()
	var k createdAPIKey
	expectData(t, h.do(http.MethodPost, "/admin/v1/tenants/"+tenantID+"/api-keys", body), http.StatusCreated, &k)
	return k
}

// TestCreateAPIKey: 201 with the raw key shown once (sgk_ and 48 base64url
// characters: 32 random bytes and their CRC32-IEEE, big-endian), its
// display prefix (the first 12 characters), id, name, status and
// created_at; the store gets the hex SHA-256 of the whole key and the
// prefix, never the key; keys do not repeat; the answer has exactly these
// members.
func TestCreateAPIKey(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		rec := h.do(http.MethodPost, "/admin/v1/tenants/acme/api-keys", `{"name":"backend"}`)
		var keys map[string]json.RawMessage
		expectData(t, rec, http.StatusCreated, &keys)
		var names []string
		for k := range keys {
			names = append(names, k)
		}
		if len(keys) != 6 || keys["key"] == nil || keys["prefix"] == nil || keys["id"] == nil || keys["status"] == nil ||
			keys["created_at"] == nil || keys["name"] == nil {
			t.Fatalf("answer members %v, want id, name, prefix, status, created_at and key", names)
		}
		var k createdAPIKey
		expectData(t, rec, http.StatusCreated, &k)
		if !apiKeyPattern.MatchString(k.Key) || credential.Check(credential.APIKey, k.Key) != nil {
			t.Fatalf("the key does not match %s or fails its check", apiKeyPattern)
		}
		body, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(k.Key, "sgk_"))
		if err != nil || len(body) != 36 || binary.BigEndian.Uint32(body[32:]) != crc32.ChecksumIEEE(body[:32]) {
			t.Fatalf("the key body is not 32 random bytes and their CRC32 (err %v)", err)
		}
		if k.Prefix != k.Key[:12] || k.Name != "backend" || k.Status != "active" || k.CreatedAt.IsZero() || k.ExpiresAt != nil {
			t.Errorf("created key = %+v", k.apiKeyView)
		}
		stored := h.keys.creates[len(h.keys.creates)-1]
		if stored.hash != hashOf(k.Key) || stored.prefix != k.Prefix || stored.tenant != "acme" || stored.name != "backend" {
			t.Errorf("the store got %+v, want the key's hash and prefix", stored)
		}
		if strings.Contains(stored.hash, k.Key) {
			t.Error("the raw key reached the store")
		}
		if seen[k.Key] {
			t.Fatalf("key repeated after %d creates", i)
		}
		seen[k.Key] = true
	}
}

// TestCreateAPIKey_ExpiresAt: an RFC 3339 time in the future is stored (in
// UTC) and answered; null or absent is no expiry; a past or present time is
// out_of_range and a malformed one invalid, and nothing is stored.
func TestCreateAPIKey_ExpiresAt(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	future := t0.Add(time.Hour)
	k := createKey(t, h, "acme", fmt.Sprintf(`{"name":"temp","expires_at":%q}`, future.In(time.FixedZone("X", 3*3600)).Format(time.RFC3339)))
	if k.ExpiresAt == nil || !k.ExpiresAt.Equal(future) {
		t.Errorf("expires_at = %v, want %s", k.ExpiresAt, future)
	}
	if got := h.keys.creates[0].expiresAt; got == nil || !got.Equal(future) || got.Location() != time.UTC {
		t.Errorf("the store got expires_at %v, want %s in UTC", got, future)
	}
	if k := createKey(t, h, "acme", `{"name":"forever","expires_at":null}`); k.ExpiresAt != nil {
		t.Errorf("null expires_at: %v", k.ExpiresAt)
	}
	before := len(h.keys.creates)
	for body, issue := range map[string]string{
		fmt.Sprintf(`{"name":"old","expires_at":%q}`, t0.Add(-time.Minute).Format(time.RFC3339)): middleware.IssueOutOfRange,
		fmt.Sprintf(`{"name":"now","expires_at":%q}`, t0.Format(time.RFC3339)):                   middleware.IssueOutOfRange,
		`{"name":"bad","expires_at":"tomorrow"}`:                                                 middleware.IssueInvalid,
		`{"name":"bad","expires_at":"2030-01-02"}`:                                               middleware.IssueInvalid,
		`{"name":"bad","expires_at":1893456000}`:                                                 middleware.IssueInvalid,
	} {
		details := expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/api-keys", body), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, "expires_at", issue) {
			t.Errorf("%s: details %+v, want expires_at/%s", body, details, issue)
		}
	}
	if len(h.keys.creates) != before {
		t.Error("a refused create reached the store")
	}
}

// TestCreateAPIKey_Refusals: a missing, empty, null or too long name and an
// unknown member are 400; a tenant that does not exist or was deleted is
// 404 NOT_FOUND; a key generator failure and a store failure are 500 and
// return no key.
func TestCreateAPIKey_Refusals(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	for body, want := range map[string][2]string{
		`{}`:             {"name", middleware.IssueRequired},
		`{"name":""}`:    {"name", middleware.IssueRequired},
		`{"name":null}`:  {"name", middleware.IssueInvalid},
		`{"name":["a"]}`: {"name", middleware.IssueInvalid},
		`{"name":"` + strings.Repeat("n", 257) + `"}`: {"name", middleware.IssueOutOfRange},
		`{"name":"ci","tenant_id":"globex"}`:          {"tenant_id", middleware.IssueUnknownField},
		`{"name":"ci","key":"sgk_x"}`:                 {"key", middleware.IssueUnknownField},
	} {
		details := expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/api-keys", body), http.StatusBadRequest, middleware.CodeValidationFailed)
		if !hasDetail(details, want[0], want[1]) {
			t.Errorf("%.40s: details %+v, want %v", body, details, want)
		}
	}
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/nobody/api-keys", `{"name":"ci"}`), http.StatusNotFound, middleware.CodeNotFound)
	h.do(http.MethodDelete, "/admin/v1/tenants/acme", nil)
	expectError(t, h.do(http.MethodPost, "/admin/v1/tenants/acme/api-keys", `{"name":"ci"}`), http.StatusNotFound, middleware.CodeNotFound)

	g := newHarness(t, withOptions(WithKeyGenerator(func() (string, error) { return "", errors.New("no entropy") })))
	g.tenants.add("acme")
	rec := g.do(http.MethodPost, "/admin/v1/tenants/acme/api-keys", `{"name":"ci"}`)
	expectError(t, rec, http.StatusInternalServerError, middleware.CodeInternalError)
	if len(g.keys.creates) != 0 {
		t.Error("a failed generation reached the store")
	}
	bad := newHarness(t, withOptions(WithKeyGenerator(func() (string, error) { return credential.Example(credential.APIKey), nil })))
	bad.tenants.add("acme")
	expectError(t, bad.do(http.MethodPost, "/admin/v1/tenants/acme/api-keys", `{"name":"ci"}`), http.StatusInternalServerError, middleware.CodeInternalError)
	if len(bad.keys.creates) != 0 {
		t.Error("a generated key the check refuses reached the store")
	}

	s := newHarness(t)
	s.tenants.add("acme")
	s.keys.err = errStore
	rec = s.do(http.MethodPost, "/admin/v1/tenants/acme/api-keys", `{"name":"ci"}`)
	expectError(t, rec, http.StatusInternalServerError, middleware.CodeInternalError)
	if strings.Contains(rec.Body.String(), "sgk_") || strings.Contains(rec.Body.String(), "db.internal") {
		t.Errorf("the 500 leaks a key or the store error: %s", rec.Body.String())
	}
}

// TestListAPIKeys: the tenant's keys only, revoked ones with their status
// and revoked_at, in (created_at, id) order, a page at a time; never the
// raw key or its hash; an unknown or deleted tenant is 404; a cursor that
// is not a key list's is 400.
func TestListAPIKeys(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	h.tenants.add("globex")
	var ids []string
	for i := 0; i < 5; i++ {
		ids = append(ids, createKey(t, h, "acme", fmt.Sprintf(`{"name":"k%d"}`, i)).ID)
		createKey(t, h, "globex", `{"name":"other"}`)
	}
	if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/api-keys/"+ids[1], nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	var got []apiKeyView
	path := "/admin/v1/tenants/acme/api-keys?limit=2"
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("the pages do not end")
		}
		rec := h.do(http.MethodGet, path, nil)
		if strings.Contains(rec.Body.String(), `"key"`) || strings.Contains(rec.Body.String(), "hash") {
			t.Fatalf("a list shows a key or a hash: %s", rec.Body.String())
		}
		var page listData[apiKeyView]
		expectData(t, rec, http.StatusOK, &page)
		got = append(got, page.Items...)
		if page.NextCursor == nil {
			break
		}
		path = "/admin/v1/tenants/acme/api-keys?limit=2&cursor=" + *page.NextCursor
	}
	if len(got) != 5 {
		t.Fatalf("listed %d keys, want acme's 5", len(got))
	}
	for i, k := range got {
		if k.ID != ids[i] {
			t.Errorf("item %d is %s, want %s (creation order)", i, k.ID, ids[i])
		}
		if want := "active"; i == 1 {
			if k.Status != "revoked" || k.RevokedAt == nil {
				t.Errorf("the revoked key is listed as %+v", k)
			}
		} else if k.Status != want {
			t.Errorf("key %d: status %s", i, k.Status)
		}
	}
	for _, tenantID := range h.keys.listings {
		if tenantID != "acme" {
			t.Errorf("a list of acme's keys asked the store for %s", tenantID)
		}
	}
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/nobody/api-keys", nil), http.StatusNotFound, middleware.CodeNotFound)
	tenantCursor := encodeCursorRaw(`["2030-01-01T00:00:00Z","acme"]`)
	details := expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/api-keys?cursor="+tenantCursor, nil), http.StatusBadRequest, middleware.CodeValidationFailed)
	if !hasDetail(details, "cursor", middleware.IssueMalformed) {
		t.Errorf("a tenant list's cursor on the key list: %+v", details)
	}
	h.keys.err = errStore
	expectError(t, h.do(http.MethodGet, "/admin/v1/tenants/acme/api-keys", nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestRevokeAPIKey_TenantScoped: the path's tenant and id are what the
// store revokes; another tenant's key, an unknown id, an id that is not a
// key id and a key already revoked are the same 404 body; the other
// tenant's key stays active; a store failure is 500, not 404.
func TestRevokeAPIKey_TenantScoped(t *testing.T) {
	h := newHarness(t)
	h.tenants.add("acme")
	h.tenants.add("globex")
	acme := createKey(t, h, "acme", `{"name":"a"}`)
	globex := createKey(t, h, "globex", `{"name":"g"}`)

	wrongTenant := h.do(http.MethodDelete, "/admin/v1/tenants/globex/api-keys/"+acme.ID, nil)
	expectError(t, wrongTenant, http.StatusNotFound, middleware.CodeNotFound)
	if got := h.keys.revokes[len(h.keys.revokes)-1]; got != [2]string{"globex", acme.ID} {
		t.Errorf("the store was asked to revoke %v, want the path's tenant and id", got)
	}
	if h.keys.rows[acme.ID].Status != "active" {
		t.Fatal("a cross-tenant revoke changed the key")
	}
	for name, id := range map[string]string{"unknown id": uuid.NewString(), "not a key id": "k-1", "sql": "1%27%20OR%20%271%27=%271"} {
		if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/api-keys/"+id, nil); rec.Code != http.StatusNotFound || rec.Body.String() != wrongTenant.Body.String() {
			t.Errorf("%s: %d %s, want the same 404 as another tenant's key", name, rec.Code, rec.Body.String())
		}
	}
	if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/api-keys/"+acme.ID, nil); rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("the owner's revoke: %d %q", rec.Code, rec.Body.String())
	}
	if rec := h.do(http.MethodDelete, "/admin/v1/tenants/acme/api-keys/"+acme.ID, nil); rec.Body.String() != wrongTenant.Body.String() {
		t.Errorf("a second revoke: %s", rec.Body.String())
	}
	if h.keys.rows[globex.ID].Status != "active" {
		t.Error("globex's key changed")
	}
	h.keys.err = errStore
	expectError(t, h.do(http.MethodDelete, "/admin/v1/tenants/globex/api-keys/"+globex.ID, nil), http.StatusInternalServerError, middleware.CodeInternalError)
}

// TestKeyWrites_DropTheTenantsCachedKeys: a key revoke, a tenant change and
// a tenant delete each drop the tenant's keys from this process's key cache
// before they answer, so this server's next check reads the change, and
// publish the tenant on api_keys_changed for the other servers; a refused
// or failed write does neither. A failing publish, or none at all without
// Valkey, still drops the keys here and answers as usual.
func TestKeyWrites_DropTheTenantsCachedKeys(t *testing.T) {
	writes := []struct {
		name   string
		method string
		path   func(keyID string) string
		body   any
		want   int
	}{
		{"revoke", http.MethodDelete, func(id string) string { return "/admin/v1/tenants/acme/api-keys/" + id }, nil, http.StatusNoContent},
		{"tenant change", http.MethodPatch, func(string) string { return "/admin/v1/tenants/acme" }, `{"invalid_envelope_action":"block"}`, http.StatusOK},
		{"tenant delete", http.MethodDelete, func(string) string { return "/admin/v1/tenants/acme" }, nil, http.StatusNoContent},
	}
	for _, w := range writes {
		t.Run(w.name, func(t *testing.T) {
			for _, mode := range []string{"valkey", "failing publish", "no valkey"} {
				var opts []harnessOption
				if mode == "no valkey" {
					opts = append(opts, withoutPublisher())
				}
				h := newHarness(t, opts...)
				if mode == "failing publish" {
					h.publisher.err = errStore
				}
				h.tenants.add("acme")
				h.tenants.add("globex")
				key := createKey(t, h, "acme", `{"name":"a"}`)
				if rec := h.do(w.method, w.path(key.ID), w.body); rec.Code != w.want {
					t.Fatalf("%s: %d %s, want %d", mode, rec.Code, rec.Body.String(), w.want)
				}
				if got := h.keyCache.invalidated(); fmt.Sprint(got) != "[acme]" {
					t.Errorf("%s: dropped the cached keys of %v, want [acme]", mode, got)
				}
				wantPublished := "[acme]"
				if mode == "no valkey" {
					wantPublished = "[]"
				}
				if got := h.publisher.keysPublished(); fmt.Sprint(got) != wantPublished {
					t.Errorf("%s: published api_keys_changed for %v, want %s", mode, got, wantPublished)
				}
			}
		})
	}

	// Refused and failed writes change nothing, so they drop and publish
	// nothing.
	h := newHarness(t)
	h.tenants.add("acme")
	key := createKey(t, h, "acme", `{"name":"a"}`)
	for _, r := range []struct {
		method, path string
		body         any
	}{
		{http.MethodDelete, "/admin/v1/tenants/globex/api-keys/" + key.ID, nil},
		{http.MethodDelete, "/admin/v1/tenants/acme/api-keys/" + uuid.NewString(), nil},
		{http.MethodPatch, "/admin/v1/tenants/acme", `{"invalid_envelope_action":"allow"}`},
		{http.MethodPatch, "/admin/v1/tenants/nobody", `{"name":"x"}`},
		{http.MethodDelete, "/admin/v1/tenants/nobody", nil},
	} {
		if rec := h.do(r.method, r.path, r.body); rec.Code < 400 {
			t.Fatalf("%s %s: %d, want a refusal", r.method, r.path, rec.Code)
		}
	}
	h.keys.err, h.tenants.err = errStore, errStore
	for _, r := range writes {
		if rec := h.do(r.method, r.path(key.ID), r.body); rec.Code != http.StatusInternalServerError {
			t.Fatalf("%s with a failing store: %d, want 500", r.name, rec.Code)
		}
	}
	if got, pub := h.keyCache.invalidated(), h.publisher.keysPublished(); len(got) != 0 || len(pub) != 0 {
		t.Errorf("refused or failed writes dropped the cached keys of %v and published %v, want neither", got, pub)
	}
}
