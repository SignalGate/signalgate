package apitest

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"gopkg.in/yaml.v3"
)

// The style rules of the API document (TestOpenAPI_Lint, make lint-openapi),
// beyond kin-openapi's own validation:
//
//   - every operation has an operationId, used by no other operation, a
//     summary, and at least one tag that the document's tags list declares;
//   - every response whose status is not 2xx carries the plane's shared
//     error body: an application/json schema that is the plane's error
//     schema (Error on the data listener, AdminError on the admin
//     listener) or an allOf whose first member is it. The two exceptions
//     are a 304, which has no body, and the /readyz 503, whose body is the
//     readiness status of ARCHITECTURE 7.5 ({"status":"not_ready"});
//   - every component is reachable from the paths (through $ref, a
//     security scheme through a security requirement): none is unused;
//   - every example validates against its schema (kin-openapi's validation
//     with examples enabled);
//   - every error code of the middleware table (the Code constants of
//     internal/server/middleware) is an answer some operation documents.

// lintErrorSchema is the shared error schema of each plane.
var lintErrorSchema = map[Plane]string{
	DataPlane:  "#/components/schemas/Error",
	AdminPlane: "#/components/schemas/AdminError",
}

// lintBodylessExceptions are the non-2xx responses that do not carry the
// error body, by operationId and status.
var lintBodylessExceptions = map[string]string{
	"readyz 503": "the readiness status of ARCHITECTURE 7.5",
}

// lintMethods are the operation keys of a path item, in a fixed order.
var lintMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// Lint returns every problem the style rules find in the document raw
// (YAML or JSON), given the error codes of the middleware table. The
// problems are sorted; none means the document passes.
func Lint(raw []byte, middlewareCodes []string) []string {
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return []string{fmt.Sprintf("the document does not parse: %v", err)}
	}
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	declaredTags := map[string]bool{}
	for _, t := range asList(root["tags"]) {
		if name, ok := asMap(t)["name"].(string); ok {
			declaredTags[name] = true
		}
	}

	paths := asMap(root["paths"])
	operationIDs := map[string][]string{}
	for _, path := range sortedKeysOf(paths) {
		item := asMap(paths[path])
		plane := PlaneOf(path)
		for _, method := range lintMethods {
			op, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			where := strings.ToUpper(method) + " " + path
			id, _ := op["operationId"].(string)
			if id == "" {
				add("%s has no operationId", where)
			} else {
				operationIDs[id] = append(operationIDs[id], where)
			}
			if s, _ := op["summary"].(string); strings.TrimSpace(s) == "" {
				add("%s has no summary", where)
			}
			tags := asList(op["tags"])
			if len(tags) == 0 {
				add("%s has no tag", where)
			}
			for _, t := range tags {
				if name, _ := t.(string); !declaredTags[name] {
					add("%s has the tag %v, which the document's tags list does not declare", where, t)
				}
			}
			responses := asMap(op["responses"])
			for _, status := range sortedKeysOf(responses) {
				code, err := strconv.Atoi(status)
				if err != nil {
					add("%s: response %q is not one status", where, status)
					continue
				}
				if code >= 200 && code < 300 {
					continue
				}
				resp := resolveRef(root, responses[status])
				_, hasBody := resp["content"]
				switch {
				case code == 304:
					if hasBody {
						add("%s: the 304 response has a body", where)
					}
					continue
				case lintBodylessExceptions[id+" "+status] != "":
					continue
				}
				if ref := errorSchemaRef(resp); ref != lintErrorSchema[plane] {
					if ref == "" {
						ref = "no error schema"
					}
					add("%s: the %d response does not carry the %s plane's error body %s (it has %s)",
						where, code, plane, lintErrorSchema[plane], ref)
				}
			}
		}
	}
	for _, id := range sortedKeysOf(operationIDs) {
		if where := operationIDs[id]; len(where) > 1 {
			add("operationId %s is used by %d operations: %s", id, len(where), strings.Join(where, ", "))
		}
	}

	for _, unused := range unusedComponents(root) {
		add("the component %s is not used", unused)
	}

	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData(raw)
	if err != nil {
		add("the document does not load: %v", err)
	} else {
		if err := doc.Validate(context.Background(), openapi3.EnableExamplesValidation()); err != nil {
			add("the document does not validate (examples included): %v", err)
		}
		documented := map[string]bool{}
		for _, item := range doc.Paths.Map() {
			for _, op := range item.Operations() {
				answers, err := DocumentedAnswers(op)
				if err != nil {
					continue // reported by the response rules above or kin-openapi
				}
				for _, a := range answers {
					documented[a.Code] = true
				}
			}
		}
		for _, c := range middlewareCodes {
			if !documented[c] {
				add("the middleware error code %s is not documented by any operation", c)
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// errorSchemaRef is the $ref of a response's JSON error body: the schema's
// own $ref, or that of its allOf's first member; "" when it has neither.
func errorSchemaRef(resp map[string]any) string {
	mt := asMap(asMap(resp["content"])["application/json"])
	schema := asMap(mt["schema"])
	if ref, ok := schema["$ref"].(string); ok {
		return ref
	}
	if all := asList(schema["allOf"]); len(all) > 0 {
		if ref, ok := asMap(all[0])["$ref"].(string); ok {
			return ref
		}
	}
	return ""
}

// resolveRef follows a local $ref ("#/components/…") to the node it names.
func resolveRef(root map[string]any, node any) map[string]any {
	m := asMap(node)
	for i := 0; i < 8; i++ {
		ref, ok := m["$ref"].(string)
		if !ok {
			return m
		}
		m = asMap(lookupPointer(root, ref))
	}
	return m
}

// lookupPointer returns the node a local JSON pointer (#/a/b) names, or nil.
func lookupPointer(root map[string]any, ref string) any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	var node any = root
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		node = asMap(node)[part]
	}
	return node
}

// unusedComponents returns every component ("<kind>/<name>") that the paths
// do not reach: through $ref, transitively, and for a security scheme
// through a security requirement of the document or an operation.
func unusedComponents(root map[string]any) []string {
	reached := map[string]bool{}
	var queue []any
	visit := func(node any) { queue = append(queue, node) }
	visit(root["paths"])
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		switch n := node.(type) {
		case map[string]any:
			if ref, ok := n["$ref"].(string); ok && strings.HasPrefix(ref, "#/components/") {
				key := strings.TrimPrefix(ref, "#/components/")
				if !reached[key] {
					reached[key] = true
					visit(lookupPointer(root, ref))
				}
			}
			for _, k := range sortedKeysOf(n) {
				if k == "security" {
					for _, req := range asList(n[k]) {
						for name := range asMap(req) {
							reached["securitySchemes/"+name] = true
						}
					}
				}
				visit(n[k])
			}
		case []any:
			for _, v := range n {
				visit(v)
			}
		}
	}
	for _, req := range asList(root["security"]) {
		for name := range asMap(req) {
			reached["securitySchemes/"+name] = true
		}
	}
	var unused []string
	components := asMap(root["components"])
	for _, kind := range sortedKeysOf(components) {
		for _, name := range sortedKeysOf(asMap(components[kind])) {
			if key := kind + "/" + name; !reached[key] {
				unused = append(unused, key)
			}
		}
	}
	return unused
}

// MiddlewareCodes returns the error codes of the middleware table: the
// string constants named Code… in the non-test files of
// internal/server/middleware, read from the source (the package is not
// imported, so its tests may use this one).
func MiddlewareCodes() ([]string, error) {
	dir := filepath.Join(moduleRoot(), "internal", "server", "middleware")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	var codes []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, ident := range vs.Names {
					if !strings.HasPrefix(ident.Name, "Code") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						return nil, err
					}
					codes = append(codes, v)
				}
			}
		}
	}
	if len(codes) == 0 {
		return nil, fmt.Errorf("no Code constant in %s", dir)
	}
	sort.Strings(codes)
	return codes, nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func sortedKeysOf[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
