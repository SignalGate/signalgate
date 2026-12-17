package doccheck

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// curlCommand returns the first curl command of an sh block in text, its
// continuation lines joined.
func curlCommand(block string) string {
	var cmd []string
	for _, l := range strings.Split(block, "\n") {
		s := strings.TrimSpace(l)
		if len(cmd) == 0 {
			if i := strings.Index(s, "curl "); i >= 0 && !strings.HasPrefix(s, "#") {
				cmd = append(cmd, s[i:])
				if !strings.HasSuffix(s, "\\") {
					break
				}
			}
			continue
		}
		cmd = append(cmd, s)
		if !strings.HasSuffix(s, "\\") {
			break
		}
	}
	return strings.Join(cmd, " ")
}

var shBlock = regexp.MustCompile("(?s)```sh\n(.*?)\n```")
var curlMethod = regexp.MustCompile(`(?:-X|--request) ([A-Z]+)`)

// TestOpenAPI_CurlCallsItsOperation: where an operation of
// docs/api/openapi.yaml outside /v0 has an sh block in its description,
// the first curl command of its last one calls that operation: its path
// (with each path parameter filled in) and its method.
func TestOpenAPI_CurlCallsItsOperation(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "docs/api/openapi.yaml")), &doc); err != nil {
		t.Fatal(err)
	}
	curls := 0
	for p, item := range doc.Paths {
		if strings.HasPrefix(p, "/v0/") {
			continue
		}
		pattern := regexp.QuoteMeta(p)
		pattern = regexp.MustCompile(`\\\{[a-z_]+\\\}`).ReplaceAllString(pattern, `[^/?"' ]+`)
		pathRx := regexp.MustCompile(`https?://[^/ "']+` + pattern + `(?:[?"' ]|$)`)
		for m, node := range item {
			method := strings.ToUpper(m)
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE":
			default:
				continue
			}
			var op struct {
				OperationID string `yaml:"operationId"`
				Description string `yaml:"description"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatal(err)
			}
			blocks := shBlock.FindAllStringSubmatch(op.Description, -1)
			if len(blocks) == 0 {
				continue
			}
			cmd := curlCommand(blocks[len(blocks)-1][1])
			if cmd == "" {
				continue
			}
			curls++
			if !pathRx.MatchString(cmd) {
				t.Errorf("%s: the curl command %q does not call %s", op.OperationID, cmd, p)
			}
			got := "GET"
			if mm := curlMethod.FindStringSubmatch(cmd); mm != nil {
				got = mm[1]
			} else if strings.Contains(cmd, " -d ") || strings.Contains(cmd, " --data") {
				got = "POST"
			}
			if got != method {
				t.Errorf("%s: the curl command sends %s, the operation is %s (%q)", op.OperationID, got, method, cmd)
			}
		}
	}
	t.Logf("%d operations with a curl example", curls)
}
