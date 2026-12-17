// Package recipes embeds the flow recipes of docs/recipes (one *.yaml file
// each) and expands a recipe into ordinary flow create bodies. The CLI
// embeds them because its container has no checkout; the server has no
// recipe concept, so a recipe is only a way to write several flows at once.
//
// A recipe file is
//
//	name: <the recipe's name, the file's base name>
//	version: 1
//	description: <one paragraph>
//	flows:
//	  - suffix: <the flow name's suffix>
//	    spec: {<flow-spec keys>}
//
// Each flow's spec holds flow-spec keys only (internal/core/flowspec) and
// never the keys that name the flow or its method pair (name, tenant_id,
// method, target_method), which the expansion sets. Every key left out takes
// its flow-spec default when the flow is created.
package recipes

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// FS holds the recipe files, one <name>.yaml per recipe.
//
//go:embed *.yaml
var FS embed.FS

// LightMediumHigh is the name of the recommended setup: three flows per
// protected step (light, medium, high).
const LightMediumHigh = "light-medium-high"

// Recipe is one parsed recipe file.
type Recipe struct {
	Name        string `yaml:"name"`
	Version     int    `yaml:"version"`
	Description string `yaml:"description"`
	Flows       []Flow `yaml:"flows"`
}

// Flow is one flow of a recipe: its name suffix and its spec keys.
type Flow struct {
	Suffix string         `yaml:"suffix"`
	Spec   map[string]any `yaml:"spec"`
}

// FlowBody is one expanded flow: its name and the flat flow create body
// ({"name", "method", "target_method", …the recipe's spec keys}) to send to
// the flow API as it is.
type FlowBody struct {
	Name string
	Body []byte
}

// version is the recipe file format this package reads.
const version = 1

var (
	recipeNameRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// flowNameRe is the flow-name format of the flow API.
	flowNameRe = regexp.MustCompile(`^[a-z0-9-]{3,64}$`)
	notNameRe  = regexp.MustCompile(`[^a-z0-9]+`)
)

// keysSetByExpand are the spec keys a recipe may not set: Expand sets them.
var keysSetByExpand = []string{"name", "tenant_id", "method", "target_method"}

// Names returns the names of the embedded recipes, sorted.
func Names() ([]string, error) {
	files, err := fs.Glob(FS, "*.yaml")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, strings.TrimSuffix(path.Base(f), ".yaml"))
	}
	sort.Strings(names)
	return names, nil
}

// Load parses the embedded recipe of that name; its file's name field must
// equal it.
func Load(name string) (Recipe, error) {
	if !recipeNameRe.MatchString(name) {
		return Recipe{}, fmt.Errorf("recipe name %q: use lower-case letters, digits and dashes", name)
	}
	raw, err := FS.ReadFile(name + ".yaml")
	if err != nil {
		return Recipe{}, fmt.Errorf("recipe %q: %w", name, err)
	}
	r, err := Parse(raw)
	if err != nil {
		return Recipe{}, fmt.Errorf("recipe %q: %w", name, err)
	}
	if r.Name != name {
		return Recipe{}, fmt.Errorf("recipe %q: the file names itself %q", name, r.Name)
	}
	return r, nil
}

// Parse reads one recipe file strictly: an unknown key, a version other than
// 1, no flows, an empty or repeated suffix, a flow without a spec or a spec
// that sets name, tenant_id, method or target_method is an error. The spec
// values are not checked here: the flow API validates each expanded flow,
// and the recipe's tests validate the embedded ones.
func Parse(raw []byte) (Recipe, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var r Recipe
	if err := dec.Decode(&r); err != nil {
		return Recipe{}, fmt.Errorf("parse: %w", err)
	}
	var extra Recipe
	if err := dec.Decode(&extra); err == nil {
		return Recipe{}, errors.New("parse: more than one YAML document")
	}
	if !recipeNameRe.MatchString(r.Name) {
		return Recipe{}, fmt.Errorf("name %q: use lower-case letters, digits and dashes", r.Name)
	}
	if r.Version != version {
		return Recipe{}, fmt.Errorf("version %d: this build reads version %d", r.Version, version)
	}
	if len(r.Flows) == 0 {
		return Recipe{}, errors.New("flows: at least one flow is required")
	}
	seen := make(map[string]bool, len(r.Flows))
	for i, f := range r.Flows {
		if !recipeNameRe.MatchString(f.Suffix) {
			return Recipe{}, fmt.Errorf("flows[%d].suffix %q: use lower-case letters, digits and dashes", i, f.Suffix)
		}
		if seen[f.Suffix] {
			return Recipe{}, fmt.Errorf("flows[%d].suffix %q: used twice", i, f.Suffix)
		}
		seen[f.Suffix] = true
		if f.Spec == nil {
			return Recipe{}, fmt.Errorf("flows[%d] (%s): spec is required", i, f.Suffix)
		}
		for _, k := range keysSetByExpand {
			if _, ok := f.Spec[k]; ok {
				return Recipe{}, fmt.Errorf("flows[%d] (%s): spec may not set %s (the expansion sets it)", i, f.Suffix, k)
			}
		}
	}
	return r, nil
}

// Prefix returns the default flow-name prefix for a method: the method in
// lower case with every run of other characters than a-z and 0-9 replaced by
// one dash, without leading or trailing dashes ("Checkout.Pay" gives
// "checkout-pay").
func Prefix(method string) string {
	return strings.Trim(notNameRe.ReplaceAllString(strings.ToLower(method), "-"), "-")
}

// Names returns the flow names an expansion with this prefix gives,
// <prefix>-<suffix> in the recipe's order, without checking them: the
// names of a step whose flows exist, for which no target is at hand.
func (r Recipe) Names(prefix string) []string {
	out := make([]string, 0, len(r.Flows))
	for _, f := range r.Flows {
		out = append(out, prefix+"-"+f.Suffix)
	}
	return out
}

// Expand returns one flow create body per flow of r, in the recipe's order,
// for the given method pair. Each flow is named <prefix>-<suffix>; an empty
// prefix means Prefix(method), which must not be empty. The body is flat: the name, the method pair
// and the flow's spec keys; every other key takes its default when the flow
// API creates the flow. An empty method or target, or a name the flow API
// would refuse, is an error.
func (r Recipe) Expand(prefix, method, target string) ([]FlowBody, error) {
	if strings.TrimSpace(method) == "" || strings.TrimSpace(target) == "" {
		return nil, errors.New("expand: method and target_method are required")
	}
	if prefix == "" {
		prefix = Prefix(method)
		if prefix == "" {
			return nil, fmt.Errorf("expand: method %q has no letter or digit to name the flows after; pass a prefix", method)
		}
	}
	out := make([]FlowBody, 0, len(r.Flows))
	for _, f := range r.Flows {
		name := prefix + "-" + f.Suffix
		if !flowNameRe.MatchString(name) {
			return nil, fmt.Errorf("expand: flow name %q must match %s (pass a shorter or simpler prefix)", name, flowNameRe)
		}
		body := make(map[string]any, len(f.Spec)+3)
		for k, v := range f.Spec {
			body[k] = v
		}
		body["name"], body["method"], body["target_method"] = name, method, target
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("expand %s: %w", name, err)
		}
		out = append(out, FlowBody{Name: name, Body: b})
	}
	return out, nil
}
