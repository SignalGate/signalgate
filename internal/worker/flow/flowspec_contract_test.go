package flow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

// flowspecValidateFixturePath is the shared verdict fixture of the flow
// contract. It belongs to internal/core/flowspec, whose own tests run it
// through flowspec.DecodeAndValidate; this package reads the same file to run
// it through the worker loader's decode path.
var flowspecValidateFixturePath = filepath.Join("..", "..", "core", "flowspec", "testdata", "flowspec-validate.v1.json")

type flowspecValidateFixture struct {
	Contract      string `json:"contract"`
	Version       int    `json:"version"`
	ValidateCases []struct {
		Name          string          `json:"name"`
		TenantID      string          `json:"tenant_id"`
		FlowName      string          `json:"flow_name"`
		Spec          json.RawMessage `json:"spec"`
		SpecRaw       *string         `json:"spec_raw"`
		RetentionDays *int            `json:"retention_days"`
		Valid         bool            `json:"valid"`
	} `json:"validate_cases"`
}

func loadFlowspecFixture(t *testing.T) flowspecValidateFixture {
	t.Helper()
	raw, err := os.ReadFile(flowspecValidateFixturePath)
	require.NoError(t, err)
	var fx flowspecValidateFixture
	require.NoError(t, json.Unmarshal(raw, &fx))
	require.Equal(t, "flowspec-validate-verdicts", fx.Contract)
	require.NotEmpty(t, fx.ValidateCases)
	return fx
}

// TestFlowSpecValidate_ContractFixtureVerdicts: every fixture spec, decoded
// through the worker's real load path (decodeFlowSpec: the shared
// flowspec.Decode with its defaults, the tenant check, Validate with the
// case's retention), gets the fixture's verdict and the same spec as the admin
// write path. The server runs the same fixture through
// flowspec.DecodeAndValidate, so a spec the server stores is never skipped by
// the worker on a reconcile under the same CH_RETENTION_DAYS.
func TestFlowSpecValidate_ContractFixtureVerdicts(t *testing.T) {
	fx := loadFlowspecFixture(t)

	for _, tc := range fx.ValidateCases {
		t.Run(tc.Name, func(t *testing.T) {
			raw := []byte(tc.Spec)
			if tc.SpecRaw != nil {
				raw = []byte(*tc.SpecRaw)
			}
			limits := flowspec.Limits{RetentionDays: 30}
			if tc.RetentionDays != nil {
				limits.RetentionDays = *tc.RetentionDays
			}
			spec, err := decodeFlowSpec(tc.TenantID, tc.FlowName, raw, limits)

			key := flowspec.FlowKey{TenantID: tc.TenantID, Name: tc.FlowName}
			coreSpec, _, coreErr := flowspec.DecodeAndValidate(key, raw, limits)
			assert.Equal(t, coreErr == nil, err == nil,
				"the worker loader and the admin write path must agree (worker: %v, server: %v)", err, coreErr)

			if !tc.Valid {
				require.Error(t, err, "fixture says INVALID: the worker's decode+Validate must reject")
				assert.Equal(t, rejectReason(coreErr), rejectReason(err), "the same rejected-spec reason")
				return
			}
			require.NoError(t, err, "fixture says VALID: the worker's decode+Validate must accept")

			// Row columns are canonical, and the worker runs exactly the
			// spec the server stores (defaults included).
			assert.Equal(t, tc.TenantID, spec.TenantID)
			assert.Equal(t, tc.FlowName, spec.Name)
			assert.Equal(t, coreSpec, spec, "the worker's decoded spec equals the admin write path's")
		})
	}
}
