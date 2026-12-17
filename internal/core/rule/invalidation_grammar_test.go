package rule

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestInvalidationGrammar_PublisherSide pins, against the grammar fixture,
// what publishers send:
//   - the channel name constant;
//   - a partial message is exactly tenant + ":" + method (FormatInvalidation);
//   - "*" is the only full-reload message (FullReloadMessage);
//   - FormatInvalidation("*", "") yields "*:", a partial reload of tenant
//     "*", never a full reload.
//
// TestParseInvalidation_GrammarFixture checks the subscriber side against the
// same cases.
func TestInvalidationGrammar_PublisherSide(t *testing.T) {
	fx := loadInvalidationGrammar(t)

	assert.Equal(t, fx.Channel, InvalidationChannel,
		"InvalidationChannel drifted from the grammar fixture")

	fullReloads := 0
	for _, tc := range fx.Cases {
		switch tc.Kind {
		case "partial":
			// The wire message for (tenant, method) is exactly
			// tenant + ":" + method. Holds for the a:b:c and "*:" cases too.
			assert.Equal(t, tc.Message, FormatInvalidation(tc.Tenant, tc.Method),
				"case %q: partial message must be the publisher's tenant:method concatenation", tc.Message)
		case "full_reload":
			fullReloads++
			assert.Equal(t, fx.FullReloadMessage, tc.Message)
		case "ignored":
			assert.NotContains(t, tc.Message, ":",
				"case %q: only colon-free messages other than * are ignored by the subscriber", tc.Message)
		default:
			t.Fatalf("case %q: unknown kind %q", tc.Message, tc.Kind)
		}
	}

	require.Equal(t, 1, fullReloads, "exactly one full-reload case must exist")
	assert.Equal(t, FullReloadMessage, fx.FullReloadMessage,
		"the full-reload wire message is the exact string \"*\"")

	// "*:" (what FormatInvalidation("*", "") produces) must be present in
	// the fixture and must not be a full reload.
	foundStarColon := false
	for _, tc := range fx.Cases {
		if tc.Message == "*:" {
			foundStarColon = true
			assert.NotEqual(t, "full_reload", tc.Kind,
				"\"*:\" is not a full reload: publish FullReloadMessage, never FormatInvalidation(\"*\", \"\")")
		}
	}
	assert.True(t, foundStarColon, "the \"*:\" case must stay pinned in the fixture")
	assert.Equal(t, "*:", FormatInvalidation("*", ""))
}
