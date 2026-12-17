// Package doccheck holds the tests that check the documents against the
// code: README.md, the guides and docs/ARCHITECTURE.md, docs/api/openapi.yaml
// and the package READMEs. It has no code of its own; its tests read the
// documents and compare them with the packages, the Makefile, the compose
// files, the fixtures and the built binary's --help output, so a change on
// either side that the other does not follow fails a named test.
package doccheck
