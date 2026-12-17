package apitest

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// Answer is one answer a route can give: its HTTP status and, for an error
// body, its code ("" for any other answer).
type Answer struct {
	Status int
	Code   string
}

func (a Answer) String() string {
	if a.Code == "" {
		return strconv.Itoa(a.Status)
	}
	return strconv.Itoa(a.Status) + " " + a.Code
}

// SortAnswers orders answers by status, then code.
func SortAnswers(a []Answer) {
	sort.Slice(a, func(i, j int) bool {
		if a[i].Status != a[j].Status {
			return a[i].Status < a[j].Status
		}
		return a[i].Code < a[j].Code
	})
}

// DocumentedAnswers returns the answers an operation of the document
// lists, sorted: one per error code of each status whose JSON body is an
// error ({ok: false, error: {code}}, its code a const or an enum), and the
// status alone ("" code) for every other response.
func DocumentedAnswers(op *openapi3.Operation) ([]Answer, error) {
	var out []Answer
	if op == nil || op.Responses == nil {
		return nil, fmt.Errorf("no responses")
	}
	for key, ref := range op.Responses.Map() {
		status, err := strconv.Atoi(key)
		if err != nil {
			return nil, fmt.Errorf("response %q: list each status, not a range or default", key)
		}
		if ref == nil || ref.Value == nil {
			return nil, fmt.Errorf("response %s is not resolved", key)
		}
		var codes []string
		if mt := ref.Value.Content.Get("application/json"); mt != nil && mt.Schema != nil {
			codes = errorCodes(mt.Schema, 0)
		}
		if len(codes) == 0 {
			out = append(out, Answer{Status: status})
			continue
		}
		for _, c := range codes {
			out = append(out, Answer{Status: status, Code: c})
		}
	}
	SortAnswers(out)
	return out, nil
}

// errorCodes returns the codes an error body schema pins at
// error.code, through allOf, oneOf and anyOf.
func errorCodes(ref *openapi3.SchemaRef, depth int) []string {
	if ref == nil || ref.Value == nil || depth > 8 {
		return nil
	}
	s := ref.Value
	var out []string
	if errRef, ok := s.Properties["error"]; ok && errRef != nil && errRef.Value != nil {
		if code, ok := errRef.Value.Properties["code"]; ok && code != nil && code.Value != nil {
			out = append(out, pinned(code.Value)...)
		}
	}
	for _, group := range []openapi3.SchemaRefs{s.AllOf, s.OneOf, s.AnyOf} {
		for _, sub := range group {
			out = append(out, errorCodes(sub, depth+1)...)
		}
	}
	sort.Strings(out)
	return dedupe(out)
}

// pinned returns the strings a schema allows when it pins them (const or
// enum), else nothing.
func pinned(s *openapi3.Schema) []string {
	var out []string
	if c, ok := s.Const.(string); ok {
		out = append(out, c)
	}
	for _, e := range s.Enum {
		if c, ok := e.(string); ok {
			out = append(out, c)
		}
	}
	return out
}

func dedupe(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// DocPath turns a gin route path (/a/:b/c) into the document's template
// (/a/{b}/c).
func DocPath(ginPath string) string {
	parts := strings.Split(ginPath, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, ":") || strings.HasPrefix(p, "*") {
			parts[i] = "{" + p[1:] + "}"
		}
	}
	return strings.Join(parts, "/")
}
