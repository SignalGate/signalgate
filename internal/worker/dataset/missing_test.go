package dataset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/SignalGate/signalgate/internal/core/fields"
)

// TestBuildLoadQuery_ReadsEveryFieldThroughIfNull pins the ECLAT load query:
// every included field is read through ColumnExpr (toString inside ifNull),
// so ClickHouse never returns a NULL into the reused scan buffer, and no
// field is read through a bare toString.
func TestBuildLoadQuery_ReadsEveryFieldThroughIfNull(t *testing.T) {
	fields := []string{"gpu_max_texture_size", "gpu_renderer", "battery_charging"}
	q := buildLoadQuery("signalgate", "events", fields, false)

	for _, f := range fields {
		assert.Contains(t, q, "ifNull(toString(e."+f+"), '')", "field %s", f)
	}
	assert.Equal(t, len(fields), strings.Count(q, "toString("),
		"one toString per field, each inside ifNull")
	assert.Equal(t, len(fields), strings.Count(q, "ifNull(toString("))
	assert.Contains(t, q, "toUInt8(e.method = {action2:String}) AS converted")
	assert.Contains(t, q, "FROM signalgate.events AS e")
	assert.Contains(t, q, "e.tenant_id = {tenant:String}")
	assert.Contains(t, q, "e.method IN ({action1:String}, {action2:String})")
	assert.Contains(t, q, "e.timestamp >= {window_start:DateTime64(3, 'UTC')}")
}

// TestColumnAndMissingExpr pins the two expressions both miners share: the
// read expression and the missing test, which is what the server's engine
// treats as absent (NULL, the empty string, an empty array).
func TestColumnAndMissingExpr(t *testing.T) {
	assert.Equal(t, "ifNull(toString(e.gpu_renderer), '')", ColumnExpr("gpu_renderer"))
	assert.Equal(t, "ifNull(toString(e.gpu_renderer), '') IN ('', '[]')", MissingExpr("gpu_renderer"))
}

// TestIsMissing: the two renderings of a missing field through ColumnExpr
// are missing; every other value, whitespace and a non-empty array
// included, is present.
func TestIsMissing(t *testing.T) {
	assert.True(t, IsMissing(""))
	assert.True(t, IsMissing("[]"))
	for _, v := range []string{" ", "0", "false", "['en']", "[ ]", "[]x", "null", "NULL"} {
		assert.False(t, IsMissing(v), "%q is a present value", v)
	}
}

// TestMinableFields: the field table decides. Its two array fields are
// skipped; every other row, a request field and a name that is not a row
// are kept, in order.
func TestMinableFields(t *testing.T) {
	kept, skipped := MinableFields([]string{"timezone", "languages", "gpu_vendor", "webrtc_local_ips", "languages_length"})
	assert.Equal(t, []string{"timezone", "gpu_vendor", "languages_length"}, kept)
	assert.Equal(t, []string{"languages", "webrtc_local_ips"}, skipped)

	kept, skipped = MinableFields([]string{"user_id", "f1", "gpu_renderer"})
	assert.Equal(t, []string{"user_id", "f1", "gpu_renderer"}, kept, "names that are not rows are kept")
	assert.Empty(t, skipped)

	kept, skipped = MinableFields(nil)
	assert.Empty(t, kept)
	assert.Empty(t, skipped)

	// Every row the table marks not minable is skipped, every minable row
	// kept: the miners follow the table, not a list of their own.
	kept, skipped = MinableFields(fields.Names())
	assert.Equal(t, fields.MinableNames(), kept)
	for _, f := range skipped {
		assert.False(t, fields.Minable(f), "%s skipped", f)
	}
	assert.Len(t, skipped, len(fields.Names())-len(fields.MinableNames()))
}
