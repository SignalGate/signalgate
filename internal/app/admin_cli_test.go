package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/docs/recipes"
	"github.com/SignalGate/signalgate/internal/cli"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/envelope/envelopetest"
	"github.com/SignalGate/signalgate/internal/server/apitest"
)

// runCLI runs one operator command the way cmd/signalgate dispatches it.
func runCLI(command func(args []string, stdout, stderr *bytes.Buffer) int, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := command(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func adminCLI(args []string, stdout, stderr *bytes.Buffer) int {
	return cli.Admin(args, strings.NewReader(""), stdout, stderr)
}

func keysCLI(args []string, stdout, stderr *bytes.Buffer) int { return cli.Keys(args, stdout, stderr) }

func sendCLI(args []string, stdout, stderr *bytes.Buffer) int {
	return cli.Send(args, strings.NewReader(""), stdout, stderr)
}

func healthCLI(args []string, stdout, stderr *bytes.Buffer) int {
	return cli.Healthcheck(args, stdout, stderr)
}

// adminJSON runs `signalgate admin -o json args…`, requires exit 0 and
// decodes stdout into v (nil: no output expected).
func adminJSON(t *testing.T, v any, args ...string) {
	t.Helper()
	code, out, errOut := runCLI(adminCLI, append([]string{"-o", "json"}, args...)...)
	require.Equalf(t, 0, code, "admin %v: stdout %q, stderr %q", args, out, errOut)
	if v != nil {
		require.NoErrorf(t, json.Unmarshal([]byte(out), v), "admin %v: %q", args, out)
	}
}

// cliProxies puts validating proxies (newPlaneProxy with check) in front of
// both listeners of s and points SIGNALGATE_ADMIN_URL at the admin one:
// every request the CLI sends through them, and every answer it gets, is
// checked against the API document.
func cliProxies(t *testing.T, s *servedRole) (data, admin *planeProxy) {
	t.Helper()
	data = newPlaneProxy(t, s.base, apitest.DataPlane, true)
	admin = newPlaneProxy(t, s.admin, apitest.AdminPlane, true)
	t.Setenv("SIGNALGATE_ADMIN_URL", admin.URL)
	return data, admin
}

// requireAllChecked logs how many exchanges the proxies checked against
// the API document and requires that they are every exchange they
// forwarded, at least min of each plane.
func requireAllChecked(t *testing.T, data, admin *planeProxy, minData, minAdmin int) {
	t.Helper()
	nd, na := len(data.exchanges()), len(admin.exchanges())
	t.Logf("the API document checked %d data-plane and %d admin exchanges of the CLI", data.checked.Load(), admin.checked.Load())
	assert.Equal(t, int64(nd), data.checked.Load(), "every data-plane exchange was checked")
	assert.Equal(t, int64(na), admin.checked.Load(), "every admin exchange was checked")
	assert.GreaterOrEqual(t, nd, minData, "data-plane exchanges")
	assert.GreaterOrEqual(t, na, minAdmin, "admin exchanges")
}

// TestAdminCLI_AgainstServe drives `signalgate admin`, `keys retire`,
// `send` and `healthcheck` against a real serve: tenants and API keys, the
// collector config and the keyring's use, the retire guard on an older
// key that just opened an envelope, the recipe expanded into three flows
// that go live together, the same as one step with protect (created, its
// status, taken live, re-run and still live, back in shadow mode, and with
// a flow whose last run tripped the guard: protect live switches none,
// status names the guard, --force goes live; paused, the rules it mined
// left in shadow mode, resumed in shadow mode, and deleted with its rules,
// a manual rule kept), a preview request, a manual block and the allow
// derived from it in the engine's verdict, export, the error answers of a
// wrong token and of explain without a sink. The CLI talks to both
// listeners through validating proxies (cliProxies), so each of its
// requests and every answer it gets is checked against the API document,
// as launchServe's readiness poll is.
func TestAdminCLI_AgainstServe(t *testing.T) {
	dsn := serveEnv(t, nil)
	dir := os.Getenv("SIGNALGATE_RSA_KEYS_DIR")
	// The deployment key (which envelopetest seals for) becomes the older
	// key: a second one written after it is the newest.
	priv, err := envelope.GenerateKey()
	require.NoError(t, err)
	newest, err := envelope.WriteKeyFile(dir, priv)
	require.NoError(t, err)
	oldKID := envelopetest.DeploymentSealer(t, "AAAAAAAAAAAAAAAAAAAAAA").Config().KID.String()
	require.NotEqual(t, oldKID, newest.KID.String())

	s := launchServe(t)
	data, admin := cliProxies(t, s)

	// Tenants and an API key.
	var tn struct {
		ID          string `json:"id"`
		CollectorID string `json:"collector_id"`
		Action      string `json:"invalid_envelope_action"`
	}
	adminJSON(t, &tn, "tenants", "create", "acme", "--name", "Acme")
	require.Equal(t, "acme", tn.ID)
	var key struct {
		Key string `json:"key"`
	}
	adminJSON(t, &key, "--tenant", "acme", "api-keys", "create", "--name", "backend")
	require.NoError(t, credential.Check(credential.APIKey, key.Key))
	var cc struct {
		KID    string `json:"kid"`
		Config string `json:"config"`
	}
	adminJSON(t, &cc, "collector-config", "--tenant", "acme")
	assert.Equal(t, newest.KID.String(), cc.KID, "the collector config names the newest key")

	// A page still sealing for the older key: send opens with it.
	oldConfig := envelopetest.DeploymentSealer(t, tn.CollectorID).Config().String()
	code, out, errOut := runCLI(sendCLI, "--url", data.URL, "--config", oldConfig, "--api-key", key.Key, "--method", "login",
		"--ip", "198.51.100.7", "--fp", `{"screen_width":1280}`)
	require.Equalf(t, 0, code, "send: stdout %q, stderr %q", out, errOut)
	var verdict struct {
		CheckID       string `json:"check_id"`
		Action        string `json:"action"`
		EnvelopeError string `json:"envelope_error"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &verdict))
	require.Equal(t, "", verdict.EnvelopeError, "the older key still opens envelopes")
	require.Equal(t, "allow", verdict.Action)

	var keys struct {
		Items []struct {
			KID             string  `json:"kid"`
			Newest          bool    `json:"newest"`
			LastOpenedAt    *string `json:"last_opened_at"`
			OpenedSinceBoot int     `json:"opened_since_boot"`
		} `json:"items"`
	}
	adminJSON(t, &keys, "keys")
	require.Len(t, keys.Items, 2)
	assert.Equal(t, newest.KID.String(), keys.Items[0].KID)
	assert.True(t, keys.Items[0].Newest)
	assert.Equal(t, oldKID, keys.Items[1].KID)
	assert.Equal(t, 1, keys.Items[1].OpenedSinceBoot)
	assert.NotNil(t, keys.Items[1].LastOpenedAt)

	// The retire guard asks this server: the older key is in use.
	code, _, errOut = runCLI(keysCLI, "retire", oldKID, "--dir", dir)
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "refusing to retire "+oldKID+": it opened an envelope at")
	assert.FileExists(t, filepath.Join(dir, oldKID+".pem"))
	code, _, errOut = runCLI(keysCLI, "retire", newest.KID.String(), "--dir", dir)
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "newest key")
	code, out, errOut = runCLI(keysCLI, "retire", oldKID, "--dir", dir, "--force")
	require.Equalf(t, 0, code, "retire --force: stdout %q, stderr %q", out, errOut)
	assert.NoFileExists(t, filepath.Join(dir, oldKID+".pem"))

	// The recipe: three flows in shadow mode, taken live together. The
	// hints name the host's binary (SIGNALGATE_CLI_COMMAND is unset) and
	// the tenant --tenant gave.
	t.Setenv("SIGNALGATE_CLI_COMMAND", "")
	code, out, errOut = runCLI(adminCLI, "--tenant", "acme", "flows", "apply", "--recipe", recipes.LightMediumHigh, "--method", "signup", "--target", "signup_verified")
	require.Equalf(t, 0, code, "flows apply: stdout %q, stderr %q", out, errOut)
	var flows struct {
		Items []struct {
			Name string `json:"name"`
			Spec struct {
				Action   string `json:"action"`
				Strategy string `json:"strategy"`
			} `json:"spec"`
		} `json:"items"`
	}
	adminJSON(t, &flows, "--tenant", "acme", "flows", "list")
	require.Len(t, flows.Items, 3)
	for i, name := range []string{"signup-light", "signup-medium", "signup-high"} {
		assert.Equal(t, name, flows.Items[i].Name)
		assert.Equal(t, "dry_run_block", flows.Items[i].Spec.Action)
	}
	assert.Equal(t, "cube", flows.Items[0].Spec.Strategy)
	// A re-run finds the stored flows equal to the expansion with the
	// server's defaults: unchanged, exit 0.
	apply := []string{"--tenant", "acme", "flows", "apply", "--recipe", recipes.LightMediumHigh, "--method", "signup", "--target", "signup_verified"}
	code, out, errOut = runCLI(adminCLI, apply...)
	require.Equalf(t, 0, code, "flows apply again: stdout %q, stderr %q", out, errOut)
	for _, name := range []string{"signup-light", "signup-medium", "signup-high"} {
		assert.Contains(t, out, "unchanged flow "+name+"\n")
	}
	code, out, errOut = runCLI(adminCLI, "--tenant", "acme", "flows", "action", "signup-light", "signup-medium", "signup-high", "block")
	require.Equalf(t, 0, code, "flows action: stdout %q, stderr %q", out, errOut)
	// Live flows differ from the recipe: a re-run fails naming --replace,
	// and --replace PUTs them back to the recipe (shadow mode); then live
	// again.
	code, out, errOut = runCLI(adminCLI, apply...)
	assert.Equalf(t, 1, code, "flows apply after the go-live: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, errOut, `differs from the recipe in action: stored "block", recipe "dry_run_block": pass --replace`)
	code, out, errOut = runCLI(adminCLI, append(apply, "--replace")...)
	require.Equalf(t, 0, code, "flows apply --replace: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "replaced flow signup-high\n")
	assert.Contains(t, out, "\n  signalgate admin --tenant acme flows action signup-light signup-medium signup-high block\n")
	code, out, errOut = runCLI(adminCLI, "--tenant", "acme", "flows", "action", "signup-light", "signup-medium", "signup-high", "block")
	require.Equalf(t, 0, code, "flows action: stdout %q, stderr %q", out, errOut)
	var flow struct {
		Spec struct {
			Action string `json:"action"`
		} `json:"spec"`
	}
	adminJSON(t, &flow, "--tenant", "acme", "flows", "get", "signup-high")
	assert.Equal(t, "block", flow.Spec.Action)
	var preview struct {
		Status   string         `json:"status"`
		Override map[string]any `json:"override"`
	}
	adminJSON(t, &preview, "--tenant", "acme", "flows", "preview", "signup-light", "--set", "conversion_threshold=0.01")
	assert.Equal(t, "pending", preview.Status)
	assert.Equal(t, 0.01, preview.Override["conversion_threshold"])
	adminJSON(t, nil, "--tenant", "acme", "flows", "disable", "signup-high")
	adminJSON(t, nil, "--tenant", "acme", "flows", "delete", "signup-high")

	// protect, in a tenant of its own: the recipe's three flows as one
	// step in shadow mode, its status, the step taken live, a re-run that
	// leaves it live, and the step back in shadow mode.
	adminJSON(t, nil, "tenants", "create", "globex")
	protect := []string{"--tenant", "globex", "protect", "--method", "otp_send", "--target", "otp_verified"}
	code, out, errOut = runCLI(adminCLI, protect...)
	require.Equalf(t, 0, code, "protect: stdout %q, stderr %q", out, errOut)
	for _, name := range []string{"otp-send-light", "otp-send-medium", "otp-send-high"} {
		assert.Contains(t, out, "created flow "+name+"\n")
	}
	assert.Contains(t, out, "step otp-send is protected in shadow mode")
	assert.Contains(t, out, "\n  signalgate admin --tenant globex protect status otp-send\n")
	assert.Contains(t, out, "\n  signalgate admin --tenant globex protect live otp-send\n")
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "status")
	require.Equalf(t, 0, code, "protect status: stdout %q, stderr %q", out, errOut)
	assert.Regexp(t, `(?m)^otp-send\s+otp_send\s+otp_verified\s+shadow\s+0\s+not run yet\s+not run yet\s+not run yet$`, out)
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "live", "otp-send")
	require.Equalf(t, 0, code, "protect live: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "step otp-send is live: a match of any of its three flows blocks\n")
	code, out, errOut = runCLI(adminCLI, protect...)
	require.Equalf(t, 0, code, "protect again: stdout %q, stderr %q", out, errOut)
	for _, name := range []string{"otp-send-light", "otp-send-medium", "otp-send-high"} {
		assert.Contains(t, out, "unchanged flow "+name+" (live)\n")
	}
	var step struct {
		Mode  string `json:"mode"`
		Flows []struct {
			Flow struct {
				Name string `json:"name"`
				Spec struct {
					Action string `json:"action"`
				} `json:"spec"`
			} `json:"flow"`
		} `json:"flows"`
	}
	adminJSON(t, &step, "--tenant", "globex", "protect", "status", "otp-send")
	assert.Equal(t, "live", step.Mode, "a re-run keeps the step live")
	require.Len(t, step.Flows, 3)
	for _, f := range step.Flows {
		assert.Equal(t, "block", f.Flow.Spec.Action, f.Flow.Name)
	}
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "shadow", "otp-send")
	require.Equalf(t, 0, code, "protect shadow: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "step otp-send is back in shadow mode\n")
	adminJSON(t, &step, "--tenant", "globex", "protect", "status", "otp-send")
	assert.Equal(t, "shadow", step.Mode)

	// The high flow's last run tripped the guard (written as the worker
	// writes it; no worker runs here): protect live reads the flows and
	// switches none, status names the guard and the two ways on, and
	// --force goes live anyway.
	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	_, err = conn.Exec(t.Context(), `UPDATE flow_specs SET last_run_status = 'guard_tripped', last_run_at = now(),
		last_error = 'the mined rules would block 0.3 of the loaded events (3 of 10), above max_blocked_fraction 0.2'
		WHERE tenant_id = 'globex' AND name = 'otp-send-high'`)
	require.NoError(t, err)
	require.NoError(t, conn.Close(context.WithoutCancel(t.Context())))
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "live", "otp-send")
	assert.Equalf(t, 1, code, "protect live with a tripped flow: stdout %q, stderr %q", out, errOut)
	assert.Empty(t, out)
	assert.Contains(t, errOut, "signalgate admin protect live: flow otp-send-high: its last run tripped the blast-radius guard: "+
		"the mined rules would block 0.3 of the loaded events (3 of 10), above max_blocked_fraction 0.2\n")
	assert.Contains(t, errOut, "signalgate admin protect live: no flow was switched; preview the flow with\n"+
		"  signalgate admin --tenant globex flows preview otp-send-high --wait\n"+
		"or take the step live anyway with\n  signalgate admin --tenant globex protect live otp-send --force\n")
	adminJSON(t, &step, "--tenant", "globex", "protect", "status", "otp-send")
	assert.Equal(t, "shadow", step.Mode, "a refused protect live switches no flow")
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "status", "otp-send")
	require.Equalf(t, 0, code, "protect status: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "\nso protect live otp-send is refused; preview the flow with\n")
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "live", "otp-send", "--force")
	require.Equalf(t, 0, code, "protect live --force: stdout %q, stderr %q", out, errOut)
	assert.Contains(t, out, "step otp-send is live: a match of any of its three flows blocks\n")
	adminJSON(t, &step, "--tenant", "globex", "protect", "status", "otp-send")
	assert.Equal(t, "live", step.Mode)

	// Each flow of the live step mines one rule (a held worker run; no
	// worker runs here, so no reconcile deletes a paused flow's rules):
	// protect pause leaves each rule answering dry_run_block and each flow
	// disabled, and protect resume starts each flow in shadow mode.
	w := newWorkerSide(t, dsn)
	otpFlows := []string{"otp-send-light", "otp-send-medium", "otp-send-high"}
	for _, name := range otpFlows {
		require.NoError(t, w.startHeldRun(t, "globex", name, passingMetrics()).finish(t), name)
		require.Equal(t, []string{"block"}, flowRules(t, w.pool, "globex", name), "the rule %s mined while live", name)
	}
	var modes struct {
		Mode  string `json:"mode"`
		Flows []struct {
			Flow struct {
				Name    string `json:"name"`
				Enabled bool   `json:"enabled"`
				Spec    struct {
					Action string `json:"action"`
				} `json:"spec"`
			} `json:"flow"`
		} `json:"flows"`
	}
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "pause", "otp-send")
	require.Equalf(t, 0, code, "protect pause: stdout %q, stderr %q", out, errOut)
	for _, name := range otpFlows {
		assert.Contains(t, out, "flow "+name+": paused (dry_run_block)\n")
		assert.Equal(t, []string{"dry_run_block"}, flowRules(t, w.pool, "globex", name), "the rule of %s after protect pause", name)
	}
	assert.Contains(t, out, "step otp-send is paused: ")
	assert.Contains(t, out, "resume it with\n  signalgate admin --tenant globex protect resume otp-send\n")
	adminJSON(t, &modes, "--tenant", "globex", "protect", "status", "otp-send")
	assert.Equal(t, "paused", modes.Mode)
	require.Len(t, modes.Flows, 3)
	for _, f := range modes.Flows {
		assert.False(t, f.Flow.Enabled, f.Flow.Name)
		assert.Equal(t, "dry_run_block", f.Flow.Spec.Action, f.Flow.Name)
	}
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "resume", "otp-send")
	require.Equalf(t, 0, code, "protect resume: stdout %q, stderr %q", out, errOut)
	for _, name := range otpFlows {
		assert.Contains(t, out, "flow "+name+": resumed (dry_run_block)\n")
	}
	assert.Contains(t, out, "step otp-send is in shadow mode: its flows mine again at once\n"+
		"take the step live with\n  signalgate admin --tenant globex protect live otp-send\n")
	adminJSON(t, &modes, "--tenant", "globex", "protect", "status", "otp-send")
	assert.Equal(t, "shadow", modes.Mode)
	require.Len(t, modes.Flows, 3)
	for _, f := range modes.Flows {
		assert.True(t, f.Flow.Enabled, f.Flow.Name)
		assert.Equal(t, "dry_run_block", f.Flow.Spec.Action, f.Flow.Name)
	}

	// protect delete --yes deletes the step's three flows and the rule each
	// one mined, and keeps a manual rule of the step's method.
	var kept struct {
		ID string `json:"id"`
	}
	adminJSON(t, &kept, "--tenant", "globex", "rules", "add", "--method", "otp_send", "--pred", "user_id=equal:e2e-kept",
		"--action", "allow", "--description", "kept by protect delete")
	type ruleList struct {
		Items []struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			SourceFlow string `json:"source_flow"`
		} `json:"items"`
	}
	for _, name := range otpFlows {
		var listed ruleList
		adminJSON(t, &listed, "--tenant", "globex", "rules", "list", "--flow", name)
		require.Len(t, listed.Items, 1, "the rule %s mined", name)
		assert.Equal(t, "auto", listed.Items[0].Type, name)
	}
	code, out, errOut = runCLI(adminCLI, "--tenant", "globex", "protect", "delete", "otp-send", "--yes")
	require.Equalf(t, 0, code, "protect delete: stdout %q, stderr %q", out, errOut)
	assert.Equal(t, "deleted flow otp-send-light and its 1 active mined rules\n"+
		"deleted flow otp-send-medium and its 1 active mined rules\n"+
		"deleted flow otp-send-high and its 1 active mined rules\n"+
		"step otp-send is deleted; manual rules are kept\n", out)
	assert.Empty(t, errOut)
	var left struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
	}
	adminJSON(t, &left, "--tenant", "globex", "flows", "list")
	assert.Empty(t, left.Items, "the step's flows after protect delete")
	for _, name := range otpFlows {
		var listed ruleList
		adminJSON(t, &listed, "--tenant", "globex", "rules", "list", "--flow", name)
		assert.Empty(t, listed.Items, "the rules of %s after protect delete", name)
		assert.Empty(t, flowRules(t, w.pool, "globex", name), "the live auto rules of %s after protect delete", name)
	}
	var manual ruleList
	adminJSON(t, &manual, "--tenant", "globex", "rules", "list", "--type", "manual")
	require.Len(t, manual.Items, 1)
	assert.Equal(t, kept.ID, manual.Items[0].ID, "the manual rule protect delete keeps")

	// A manual block, then the allow derived from it outranks it.
	var block struct {
		ID       string `json:"id"`
		Priority int    `json:"priority"`
	}
	adminJSON(t, &block, "--tenant", "acme", "rules", "add", "--method", "login", "--pred", "ip=equal:198.51.100.7",
		"--action", "block", "--description", "known bad address")
	evaluated := func() string {
		var ev struct {
			Action string `json:"action"`
		}
		adminJSON(t, &ev, "--tenant", "acme", "evaluate", "--method", "login", "--ip", "198.51.100.7", "--field", "screen_width=1280")
		return ev.Action
	}
	eventually(t, func() bool { return evaluated() == "block" }, "the manual block reaches the engine")
	var allow struct {
		ID       string `json:"id"`
		Action   string `json:"action"`
		Priority int    `json:"priority"`
	}
	adminJSON(t, &allow, "--tenant", "acme", "rules", "allow", "--like", block.ID)
	assert.Equal(t, "allow", allow.Action)
	assert.Equal(t, block.Priority+1, allow.Priority)
	eventually(t, func() bool { return evaluated() == "allow" }, "the derived allow outranks the block")
	var rules struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	adminJSON(t, &rules, "--tenant", "acme", "rules", "list", "--type", "manual")
	assert.Len(t, rules.Items, 2)
	adminJSON(t, nil, "--tenant", "acme", "rules", "rm", allow.ID)

	// Export: the settings, the two flows left, the manual block.
	var exp struct {
		Format string `json:"format"`
		Flows  []struct {
			Name string `json:"name"`
		} `json:"flows"`
		Rules []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	adminJSON(t, &exp, "--tenant", "acme", "export")
	assert.Equal(t, "signalgate-export/v1", exp.Format)
	assert.Len(t, exp.Flows, 2)
	require.Len(t, exp.Rules, 1)
	assert.Equal(t, block.ID, exp.Rules[0].ID)

	adminJSON(t, &tn, "tenants", "set", "acme", "--invalid-envelope-action", "block")
	assert.Equal(t, "block", tn.Action)
	code, out, _ = runCLI(adminCLI, "status")
	assert.Equal(t, 0, code)
	assert.Contains(t, out, "ready: true")
	code, out, errOut = runCLI(healthCLI, "--url", data.URL)
	assert.Equalf(t, 0, code, "healthcheck: stderr %q", errOut)
	assert.Equal(t, "server ok\n", out)

	// Error answers: explain without a sink, another deployment's token.
	code, _, errOut = runCLI(adminCLI, "--tenant", "acme", "explain", verdict.CheckID)
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "500 INTERNAL_ERROR")
	assert.Contains(t, errOut, "EVENT_SINK=none")
	other, err := credential.New(credential.AdminToken)
	require.NoError(t, err)
	t.Setenv("SIGNALGATE_ADMIN_TOKEN", other)
	code, _, errOut = runCLI(adminCLI, "tenants", "list")
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "401 UNAUTHORIZED")

	requireAllChecked(t, data, admin, 2, 30)
}

// TestAdminCLI_ExplainAndPreviewWithTheWorker: against a real serve with
// the ClickHouse sink and a real worker, `signalgate admin explain` finds
// a check `send` made (once the sink wrote its row: NOT_YET_VISIBLE until
// then) and `flows preview --wait` returns the worker's finished preview,
// with the pass's run metrics. Both listeners sit behind validating
// proxies, so every request and answer of the steps is checked against the
// API document.
func TestAdminCLI_ExplainAndPreviewWithTheWorker(t *testing.T) {
	ctx := t.Context()
	chDB := chDatabaseName(t)
	serveEnv(t, withClickHouse(chDB, map[string]string{"EVENT_SINK": "clickhouse"}))
	require.NoError(t, RunMigrate(ctx, "v-test"))
	s := launchServe(t)
	launchWorker(t)
	data, admin := cliProxies(t, s)

	var tn struct {
		CollectorID string `json:"collector_id"`
	}
	adminJSON(t, &tn, "tenants", "create", "acme")
	var key struct {
		Key string `json:"key"`
	}
	adminJSON(t, &key, "--tenant", "acme", "api-keys", "create", "--name", "backend")
	var cc struct {
		Config string `json:"config"`
	}
	adminJSON(t, &cc, "--tenant", "acme", "collector-config")

	// A check sealed with the served config, then explained.
	code, out, errOut := runCLI(sendCLI, "--url", data.URL, "--config", cc.Config, "--api-key", key.Key, "--method", "login",
		"--user-id", "cli-explain", "--ip", "198.51.100.9", "--fp", `{"screen_width":1280}`)
	require.Equalf(t, 0, code, "send: stdout %q, stderr %q", out, errOut)
	var verdict struct {
		CheckID       string `json:"check_id"`
		Action        string `json:"action"`
		EnvelopeError string `json:"envelope_error"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &verdict))
	require.Equal(t, "", verdict.EnvelopeError, "the served config seals an envelope the server opens")
	var explained struct {
		CheckID       string `json:"check_id"`
		UserID        string `json:"user_id"`
		Method        string `json:"method"`
		IP            string `json:"ip"`
		Verdict       string `json:"verdict"`
		EnvelopeError string `json:"envelope_error"`
		Matched       []any  `json:"matched"`
	}
	notYet := 0
	eventually(t, func() bool {
		code, out, errOut := runCLI(adminCLI, "-o", "json", "--tenant", "acme", "explain", verdict.CheckID)
		if code != 0 {
			require.Containsf(t, errOut, "404 NOT_YET_VISIBLE", "explain before the row is written: %s", errOut)
			notYet++
			return false
		}
		require.NoError(t, json.Unmarshal([]byte(out), &explained), "explain: %s", out)
		return true
	}, "explain finds the check")
	t.Logf("explain answered NOT_YET_VISIBLE %d times before the row was written", notYet)
	assert.Equal(t, verdict.CheckID, explained.CheckID)
	assert.Equal(t, "cli-explain", explained.UserID)
	assert.Equal(t, "login", explained.Method)
	assert.Equal(t, "198.51.100.9", explained.IP)
	assert.Equal(t, verdict.Action, explained.Verdict)
	assert.Equal(t, "", explained.EnvelopeError)
	assert.Empty(t, explained.Matched, "no rule matched")

	// A flow and the worker's preview of it, waited for.
	adminJSON(t, nil, "--tenant", "acme", "flows", "create", "signup-preview", "--method", "signup", "--target", "signup_verified", "--disabled")
	start := time.Now()
	code, out, errOut = runCLI(adminCLI, "-o", "json", "--tenant", "acme", "flows", "preview", "signup-preview",
		"--set", "conversion_threshold=0.01", "--wait", "--wait-timeout", "60s")
	require.Equalf(t, 0, code, "flows preview --wait: stdout %q, stderr %q", out, errOut)
	t.Logf("the worker's preview finished %v after the request", time.Since(start).Round(time.Millisecond))
	var pv struct {
		Name     string         `json:"name"`
		Status   string         `json:"status"`
		Override map[string]any `json:"override"`
		RanAt    *time.Time     `json:"ran_at"`
		Result   *struct {
			Metrics *struct {
				RowsTotal *int64 `json:"rows_total"`
			} `json:"metrics"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &pv), "preview: %s", out)
	assert.Equal(t, "signup-preview", pv.Name)
	assert.Contains(t, []string{"ok", "zero_rules", "guard_tripped"}, pv.Status, "a finished pass with a result")
	assert.Equal(t, 0.01, pv.Override["conversion_threshold"])
	require.NotNil(t, pv.RanAt, "ran_at")
	require.NotNil(t, pv.Result, "the preview's result")
	require.NotNil(t, pv.Result.Metrics, "the pass's run metrics")
	require.NotNil(t, pv.Result.Metrics.RowsTotal, "rows_total")

	requireAllChecked(t, data, admin, 1, 6)
}
