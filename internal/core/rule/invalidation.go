package rule

import "strings"

// InvalidationChannel is the Valkey/Redis Pub/Sub channel the worker
// publishes rule changes on and the server's rule sync subscribes to.
const InvalidationChannel = "rule_invalidation"

// FullReloadMessage is the one message that asks every subscriber to reload
// every partition.
const FullReloadMessage = "*"

// InvalidationKind classifies a rule_invalidation message. The string values
// are the "kind" vocabulary of testdata/rule-invalidation-grammar.v1.json.
type InvalidationKind string

const (
	// InvalidationFullReload is the exact message "*": reload every partition.
	InvalidationFullReload InvalidationKind = "full_reload"
	// InvalidationPartial is "tenant:method": reload one partition.
	InvalidationPartial InvalidationKind = "partial"
	// InvalidationIgnored is anything else (no colon, not "*"): dropped.
	InvalidationIgnored InvalidationKind = "ignored"
)

// FormatInvalidation returns the partial-reload message for one partition:
// tenantID + ":" + method, the same string as PartitionKey.
//
// Never use it for a full reload: FormatInvalidation("*", "") yields "*:",
// which ParseInvalidation reads as a partial reload of a tenant named "*".
// Publish FullReloadMessage instead.
func FormatInvalidation(tenantID, method string) string {
	return PartitionKey(tenantID, method)
}

// ParseInvalidation is the subscriber side of the rule_invalidation grammar:
//   - exactly "*" is a full reload, and the only one;
//   - otherwise the message splits at the first colon into a partial reload
//     of (tenant, method). Everything after the first colon is the method, so
//     a method may itself contain colons ("a:b:c" is tenant "a", method
//     "b:c"); a tenant id cannot;
//   - anything else is ignored.
//
// "*:" is a partial reload of a tenant called "*", not a full reload.
func ParseInvalidation(msg string) (kind InvalidationKind, tenantID, method string) {
	if msg == FullReloadMessage {
		return InvalidationFullReload, "", ""
	}
	parts := strings.SplitN(msg, ":", 2)
	if len(parts) == 2 {
		return InvalidationPartial, parts[0], parts[1]
	}
	return InvalidationIgnored, "", ""
}
