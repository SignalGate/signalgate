// Package smoke tests compose.yml end to end: the whole stack on this
// host, on the image `make image` built, run the way a user runs it, twice
// on the same volumes. The stack test (TestSmoke) is behind the build tag
// smoke (`make smoke`), so `go test ./...` never compiles it; the file
// without the tag holds the preflight's check for compose.yml's fixed names
// and its test over a fake docker, which `go test ./...` runs.
//
// compose.yml's names are fixed (the project, its volumes and the network
// signalgate), so the smoke refuses to run when any of them exists. After
// its first up the test's cleanup takes the stack down with its volumes
// and removes the run's copy of the secrets, after a failed step too; an
// interrupted run leaves both behind. It publishes the server on free host
// ports. Secrets stay in their volumes: the smoke compares them with cmp
// inside throwaway containers and never prints one.
package smoke

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// output is what one docker command printed and its exit status.
type output struct {
	stdout, stderr string
	code           int
	took           time.Duration
}

// docker runs one docker command (its arguments after "docker"). err is set
// only when docker could not run or did not exit within timeout; a non-zero
// exit is in output.code.
type docker func(timeout time.Duration, args ...string) (output, error)

// lines splits output into its non-empty trimmed lines.
func lines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// listing runs a read-only docker command and returns its stdout, or an
// error when it failed.
func listing(run docker, args ...string) (string, error) {
	o, err := run(time.Minute, args...)
	if err != nil {
		return "", err
	}
	if o.code != 0 {
		return "", fmt.Errorf("docker %s: exit %d: %s", strings.Join(args, " "), o.code, strings.TrimSpace(o.stderr))
	}
	return o.stdout, nil
}

// checkLeftovers is the part of the preflight that looks for what the smoke
// must never run beside: an object of compose.yml's fixed names (the
// project, its containers and volumes, the network), which may be someone's
// real deployment. It only lists, and changes nothing. The refusal names
// each object.
func checkLeftovers(run docker, project, network string) error {
	ls, err := listing(run, "compose", "ls", "-a", "--format", "json")
	if err != nil {
		return err
	}
	var projects []struct{ Name string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(ls)), &projects); err != nil {
		return fmt.Errorf("docker compose ls: %v", err)
	}
	var found []string
	for _, p := range projects {
		if p.Name == project {
			found = append(found, "the compose project "+project)
		}
	}
	ps, err := listing(run, "ps", "-a", "--filter", "label=com.docker.compose.project="+project, "--format", "{{.Names}}")
	if err != nil {
		return err
	}
	if cs := lines(ps); len(cs) > 0 {
		found = append(found, fmt.Sprintf("%d containers of that project (%s)", len(cs), strings.Join(cs, ", ")))
	}
	nets, err := listing(run, "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return err
	}
	if slices.Contains(lines(nets), network) {
		found = append(found, "the network "+network)
	}
	vols, err := listing(run, "volume", "ls", "--format", "{{.Name}}")
	if err != nil {
		return err
	}
	for _, v := range lines(vols) {
		if strings.HasPrefix(v, project+"_") {
			found = append(found, "the volume "+v)
		}
	}
	if len(found) == 0 {
		return nil
	}
	return fmt.Errorf("preflight: the smoke runs compose.yml with its fixed names and never touches what it did not create."+
		" This host has %s. Stop that stack first (docker compose down in its directory; add -v only if its data may go).",
		strings.Join(found, ", "))
}

// fakeDocker answers docker commands from a table, by the command line.
type fakeDocker struct {
	answers map[string]output
}

func (f *fakeDocker) run(_ time.Duration, args ...string) (output, error) {
	return f.answers[strings.Join(args, " ")], nil
}

// TestCheckLeftovers_RefusesTheFixedNames: an object of compose.yml's
// names refuses the run with the advice to stop that stack, which may be a
// real deployment (no remove command for it).
func TestCheckLeftovers_RefusesTheFixedNames(t *testing.T) {
	f := &fakeDocker{answers: map[string]output{
		"compose ls -a --format json": {stdout: `[{"Name":"signalgate"}]`},
		"ps -a --filter label=com.docker.compose.project=signalgate --format {{.Names}}": {stdout: "signalgate-server-1\n"},
		"network ls --format {{.Name}}": {stdout: "bridge\nsignalgate\n"},
		"volume ls --format {{.Name}}":  {stdout: "signalgate_sg-keyring\nsgsmoke-0a1b2c3d-secrets\n"},
	}}
	err := checkLeftovers(f.run, "signalgate", "signalgate")
	if err == nil {
		t.Fatal("checkLeftovers passed beside the fixed-name stack")
	}
	msg := err.Error()
	for _, want := range []string{"the compose project signalgate", "1 containers of that project (signalgate-server-1)",
		"the network signalgate", "the volume signalgate_sg-keyring", "docker compose down in its directory"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not name %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "rm signalgate") || strings.Contains(msg, "rm -f signalgate") {
		t.Errorf("the refusal gives a remove command for the fixed-name stack:\n%s", msg)
	}
}
