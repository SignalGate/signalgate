package middleware

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// adminProbePath is a documented admin route the probes mount on, so their
// refusals are checked against the API document (the probe's own 200
// answers are not the route's).
const adminProbePath = "/admin/v1/status"

// adminProbe mounts AdminAuth(token) on GET adminProbePath, which answers
// 200 with the principal it got, behind the access log as the admin
// listener runs it.
func adminProbe(token string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID(), AccessLog("admin"))
	r.GET(adminProbePath, AdminAuth(token), func(c *gin.Context) {
		p, ok := PrincipalFrom(c)
		c.JSON(http.StatusOK, gin.H{"superuser": p.Superuser, "set": ok})
	})
	return r
}

// TestAdminAuth: only the configured admin token passes and yields the
// superuser principal; every other bearer is 401 UNAUTHORIZED, the ones
// that are no admin token at all with MsgExpectedAdminToken, a valid token
// of another deployment with MsgInvalidAdminToken; the access log names the
// reason and never the value; an empty configured token refuses all.
func TestAdminAuth(t *testing.T) {
	token, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	other, err := credential.New(credential.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	apiKey, err := credential.New(credential.APIKey)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	r := adminProbe(token)
	for _, tc := range []struct {
		name, header, message string
	}{
		{"no header", "", MsgExpectedAdminToken},
		{"basic", "Basic " + token, MsgExpectedAdminToken},
		{"bearer in lower case", "bearer " + token, MsgExpectedAdminToken},
		{"an API key", "Bearer " + apiKey, MsgExpectedAdminToken},
		{"truncated", "Bearer " + token[:len(token)-2], MsgExpectedAdminToken},
		{"the example", "Bearer " + credential.Example(credential.AdminToken), MsgExpectedAdminToken},
		{"a trailing space", "Bearer " + token + " ", MsgExpectedAdminToken},
		{"another deployment's token", "Bearer " + other, MsgInvalidAdminToken},
	} {
		req := httptest.NewRequest(http.MethodGet, adminProbePath, nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		apitest.ValidateAdmin(t, req, rec)
		var resp Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusUnauthorized || resp.Error == nil || resp.Error.Code != CodeUnauthorized || resp.Error.Message != tc.message {
			t.Errorf("%s: %d %s, want 401 %q", tc.name, rec.Code, rec.Body.String(), tc.message)
		}
	}
	for _, secret := range []string{token, other, apiKey} {
		if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), secret[4:20]) {
			t.Fatal("the refusal log holds a credential")
		}
	}
	if !strings.Contains(logs.String(), "msg=request") || !strings.Contains(logs.String(), `reason="not this deployment's admin token"`) ||
		!strings.Contains(logs.String(), `reason="no Authorization header"`) || !strings.Contains(logs.String(), "code=UNAUTHORIZED") {
		t.Errorf("the access log does not name the reasons: %s", logs.String())
	}

	req := httptest.NewRequest(http.MethodGet, adminProbePath, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"set":true,"superuser":true}` {
		t.Errorf("the admin token: %d %s", rec.Code, rec.Body.String())
	}

	empty := adminProbe("")
	rec = httptest.NewRecorder()
	empty.ServeHTTP(rec, req)
	apitest.ValidateAdmin(t, req, rec)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("an empty configured token accepted a bearer: %d", rec.Code)
	}
}

// TestAuthorize: the superuser covers every tenant and the deployment; the
// zero principal covers nothing; PrincipalFrom is false on a route without
// AdminAuth.
func TestAuthorize(t *testing.T) {
	for _, scope := range []string{"acme", "globex", AllTenants} {
		if err := Authorize(Principal{Superuser: true}, scope); err != nil {
			t.Errorf("superuser on %q: %v", scope, err)
		}
		if err := Authorize(Principal{}, scope); err != ErrForbidden {
			t.Errorf("the zero principal on %q: %v, want ErrForbidden", scope, err)
		}
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	if _, ok := PrincipalFrom(c); ok {
		t.Error("a principal without AdminAuth")
	}
	SetPrincipal(c, Principal{Superuser: true})
	if p, ok := PrincipalFrom(c); !ok || !p.Superuser {
		t.Errorf("SetPrincipal: %+v %v", p, ok)
	}
}

// decodeProbePath is the documented admin route the decode probe mounts
// on (its refusals are checked against the API document).
const decodeProbePath = "/admin/v1/tenants"

// decodeProbe decodes the body of POST decodeProbePath into a struct and
// answers the decoded value.
type decodeTarget struct {
	Name  string           `json:"name"`
	Count int              `json:"count"`
	Inner struct{ A bool } `json:"inner"`
	Opt   Optional[string] `json:"opt"`
}

func decodeProbe(limit int64) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequestID())
	r.POST(decodeProbePath, BodyLimit(limit), func(c *gin.Context) {
		var v decodeTarget
		if !DecodeJSON(c, &v) {
			return
		}
		c.JSON(http.StatusOK, gin.H{"name": v.Name, "count": v.Count, "set": v.Opt.Set, "null": v.Opt.Null, "opt": v.Opt.Value})
	})
	return r
}

// TestDecodeJSON: one JSON object decodes; an unknown member is
// unknown_field naming it; a wrong type is invalid naming the member's path;
// an empty body is required; null, an array, a string, broken JSON and
// data after the object are malformed; a body over the route's limit is
// 413; Optional tells absent, null and a value apart.
func TestDecodeJSON(t *testing.T) {
	r := decodeProbe(AdminBodyLimit)
	post := func(body string) (*httptest.ResponseRecorder, Response) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, decodeProbePath, strings.NewReader(body))
		req.Header.Set("Content-Type", JSONMediaType)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			apitest.ValidateAdmin(t, req, rec)
		}
		var resp Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%q: %v (%s)", body, err, rec.Body.String())
		}
		return rec, resp
	}
	for body, want := range map[string]string{
		`{"name":"a","count":2}`:          `{"count":2,"name":"a","null":false,"opt":"","set":false}`,
		` {"opt":null} `:                  `{"count":0,"name":"","null":true,"opt":"","set":true}`,
		`{"opt":"x"}`:                     `{"count":0,"name":"","null":false,"opt":"x","set":true}`,
		"{\"name\":\"a\"}\n":              `{"count":0,"name":"a","null":false,"opt":"","set":false}`,
		`{"name":"a","inner":{"A":true}}`: `{"count":0,"name":"a","null":false,"opt":"","set":false}`,
	} {
		rec, _ := post(body)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
			t.Errorf("%q: %d %s, want %s", body, rec.Code, rec.Body.String(), want)
		}
	}
	for _, tc := range []struct{ body, field, issue string }{
		{`{"name":"a","extra":1}`, "extra", IssueUnknownField},
		{`{"inner":{"A":true,"B":1}}`, "B", IssueUnknownField},
		{`{"name":5}`, "name", IssueInvalid},
		{`{"count":"5"}`, "count", IssueInvalid},
		{`{"inner":{"A":"yes"}}`, "inner.A", IssueInvalid},
		{`{"opt":7}`, "opt", IssueInvalid},
		{``, "body", IssueRequired},
		{`   `, "body", IssueRequired},
		{`null`, "body", IssueMalformed},
		{`[]`, "body", IssueMalformed},
		{`"x"`, "body", IssueMalformed},
		{`{"name":`, "body", IssueMalformed},
		{`{"name":"a"} {}`, "body", IssueMalformed},
		{`{"name":"a"}x`, "body", IssueMalformed},
	} {
		rec, resp := post(tc.body)
		if rec.Code != http.StatusBadRequest || resp.Error == nil || resp.Error.Code != CodeValidationFailed ||
			len(resp.Error.Details) != 1 || resp.Error.Details[0].Field != tc.field || resp.Error.Details[0].Issue != tc.issue {
			t.Errorf("%q: %d %s, want 400 with %s/%s", tc.body, rec.Code, rec.Body.String(), tc.field, tc.issue)
		}
	}
	small := decodeProbe(16)
	req := httptest.NewRequest(http.MethodPost, decodeProbePath, strings.NewReader(`{"name":"too long for sixteen"}`))
	req.Header.Set("Content-Type", JSONMediaType)
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	small.ServeHTTP(rec, req)
	apitest.ValidateAdmin(t, req, rec)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), CodePayloadTooLarge) {
		t.Errorf("over the limit: %d %s", rec.Code, rec.Body.String())
	}
}
