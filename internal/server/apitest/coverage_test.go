package apitest

import (
	"fmt"
	"net/http"
	"testing"
)

// TestDocumentedAnswers: an operation's answers are its statuses, with each
// error status split by the codes its body pins (const or enum).
func TestDocumentedAnswers(t *testing.T) {
	d := Doc(t)
	for _, tc := range []struct{ method, path, want string }{
		{http.MethodPost, "/admin/v1/tenants/{tenant}/rules",
			"[201 400 INVALID_PREDICATE 400 VALIDATION_FAILED 401 UNAUTHORIZED 404 NOT_FOUND 413 PAYLOAD_TOO_LARGE 415 UNSUPPORTED_MEDIA_TYPE 500 INTERNAL_ERROR]"},
		{http.MethodGet, "/admin/v1/tenants/{tenant}/checks/{check_id}",
			"[200 400 VALIDATION_FAILED 401 UNAUTHORIZED 404 NOT_FOUND 404 NOT_YET_VISIBLE 413 PAYLOAD_TOO_LARGE 500 INTERNAL_ERROR]"},
		{http.MethodGet, "/readyz", "[200 503]"},
		{http.MethodGet, "/v1/collector.js", "[200 304 503 COLLECTOR_NOT_BUILT]"},
	} {
		got, err := DocumentedAnswers(d.Paths.Value(tc.path).GetOperation(tc.method))
		if err != nil || fmt.Sprint(got) != tc.want {
			t.Errorf("%s %s: %v %v, want %s", tc.method, tc.path, got, err, tc.want)
		}
	}
	if got := DocPath("/admin/v1/tenants/:tenant/rules/:id"); got != "/admin/v1/tenants/{tenant}/rules/{id}" {
		t.Errorf("DocPath: %s", got)
	}
}
