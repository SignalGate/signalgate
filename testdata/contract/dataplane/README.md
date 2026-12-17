# Data-plane error fixtures

Each file is one row of the data-plane error table or of the integration
errors (sections 10.2 and 10.3 of
[ARCHITECTURE.md](../../../docs/ARCHITECTURE.md)): its requests, the
server's answers and an example answer. The server's tests read every
`*.v1.json` file here. Every file uses these directives.

Request directives: authorization `"$api_key"` is a valid key of the
fixture tenant, `"$unknown_api_key"` a well-formed key no tenant holds,
`"$lookup_failure"` a valid key whose lookup fails; a missing authorization
sends no header. In body, `"$now"`, `"$now-11m"` and `"$now+11m"` are
RFC 3339 times relative to the server's clock, and `"$envelope:<kind>"` is
an sgo1 envelope sealed at test time: valid, other_deployment (another
server's key), other_tenant (another collector_id), tampered (one
ciphertext byte changed), expired (inner ts 10 minutes old), future (inner
ts 10 minutes ahead), reused (a valid envelope sent once before).
body_bytes asks for a JSON body of that many bytes. A body is sent with
Content-Type application/json unless content_type is given: its value is
sent in its place, and the empty string sends no Content-Type. In
response, `"$invalid_envelope_action"` is the fixture tenant's
invalid_envelope_action, raw is the code stored with the row and logged.
runs_on names the harnesses that run the case: handler (the data-plane
handler tests, with fakes) and server (a real signalgate serve with
Postgres and Valkey); absent means both.
