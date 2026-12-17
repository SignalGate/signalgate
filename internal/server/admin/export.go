package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/storage"
)

// ExportFormat names the export's format and version.
const ExportFormat = "signalgate-export/v1"

// exportView is a tenant export (ARCHITECTURE 10.12): the tenant's settings,
// its flows with their full specs and its manual rules in the rules API's
// shape. It never holds API keys, the admin token, the keyring, the
// collector config, events or auto rules (the flows mine those again).
type exportView struct {
	Format     string       `json:"format"`
	ExportedAt string       `json:"exported_at"`
	Tenant     exportTenant `json:"tenant"`
	Flows      []exportFlow `json:"flows"`
	Rules      []ruleView   `json:"rules"`
}

type exportTenant struct {
	ID                    string      `json:"id"`
	Name                  string      `json:"name"`
	InvalidEnvelopeAction rule.Action `json:"invalid_envelope_action"`
}

// exportFlow is a flow as the export holds it: the body a create of the
// nested form takes ({name, enabled, spec}). The spec carries every field
// but tenant_id, so it can be created under another tenant.
type exportFlow struct {
	Name    string          `json:"name"`
	Enabled bool            `json:"enabled"`
	Spec    json.RawMessage `json:"spec"`
}

// withoutMember returns the JSON object obj without its member name, the
// other members in their order.
func withoutMember(obj []byte, name string) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(obj))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var out bytes.Buffer
	out.WriteByte('{')
	first := true
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		if key == name {
			continue
		}
		if !first {
			out.WriteByte(',')
		}
		first = false
		k, _ := json.Marshal(key)
		out.Write(k)
		out.WriteByte(':')
		out.Write(val)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON object")
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// Export is GET …/export: the tenant's signalgate-export/v1 document, its
// flows by name and its live manual rules in (created_at, id) order. Treat
// it like the database it came from: rule values can be personal data (IP
// addresses, user agents). 404 when the tenant does not exist or was
// deleted.
func (h *Handler) Export(c *gin.Context) {
	t, found := h.liveTenant(c)
	if !found {
		return
	}
	ctx := c.Request.Context()
	flows, err := h.deps.Flows.List(ctx, storage.ListFilter{TenantID: t.ID})
	if err != nil {
		internalError(c, "list the flows", err)
		return
	}
	manual, err := h.deps.Rules.ListManual(ctx, t.ID)
	if err != nil {
		internalError(c, "list the manual rules", err)
		return
	}
	now := h.now()
	out := exportView{
		Format:     ExportFormat,
		ExportedAt: now.UTC().Format("2006-01-02T15:04:05Z07:00"),
		Tenant:     exportTenant{ID: t.ID, Name: t.Name, InvalidEnvelopeAction: t.InvalidEnvelopeAction},
		Flows:      make([]exportFlow, 0, len(flows)),
		Rules:      make([]ruleView, 0, len(manual)),
	}
	for _, f := range flows {
		spec, err := withoutMember(f.Spec, "tenant_id")
		if err != nil {
			internalError(c, "export the flow "+f.Name, err)
			return
		}
		out.Flows = append(out.Flows, exportFlow{Name: f.Name, Enabled: f.Enabled, Spec: spec})
	}
	for _, r := range manual {
		out.Rules = append(out.Rules, viewRule(r, now))
	}
	ok(c, http.StatusOK, out)
}
