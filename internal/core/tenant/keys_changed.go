package tenant

// KeysChangedChannel is the Valkey Pub/Sub channel a server publishes on
// after an admin write that changes what an API-key lookup reads: a key
// revoke, a tenant change and a tenant delete. The message is the tenant's
// id and nothing else. Every server subscribes and drops that tenant's keys
// from its API-key cache (middleware.KeyCache); the server that made the
// write has already dropped them. A lost message, or a server that is not
// subscribed, only waits for the cache to read the key again, within 30 s.
// The channel is apart from rule_invalidation, whose grammar it leaves
// unchanged, and a server that does not know it ignores it.
const KeysChangedChannel = "api_keys_changed"
