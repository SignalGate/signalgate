# The two calls over HTTP

Any backend can call the data plane directly: two JSON `POST`s with the
tenant's API key as a bearer token, and the browser's envelope passed
through unparsed. The `signalgate` binary seals a test envelope the way
the browser collector does. Until the first release, `make build` in a
checkout gives `bin/signalgate`, and the commands below run it from the
checkout's root; with a release archive, run its `signalgate` instead.

```sh
export SIGNALGATE_OSS_URL=http://localhost:8080
export SIGNALGATE_OSS_API_KEY=sgk_...   # docker compose run --rm cli credentials show
export SG_CONFIG=sgc1_...               # the collector config, from the same output
(umask 077; printf 'Authorization: Bearer %s\n' "$SIGNALGATE_OSS_API_KEY" > auth.hdr)
```

The last line writes the key to a header file only you can read. curl
reads it with `-H @auth.hdr`, so the key is not in curl's argument list,
which other users of the host can see. Delete the file when you are done.

## Before the action: `POST /v1/check`

```sh
ENVELOPE=$(bin/signalgate seal --config "$SG_CONFIG")   # a real page sends its own
curl -sS "$SIGNALGATE_OSS_URL/v1/check" \
  -H @auth.hdr \
  -H "Content-Type: application/json" \
  -d '{"user_id":"user-1","ip":"198.51.100.7","method":"otp_send","timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","envelope":"'"$ENVELOPE"'"}'
# {"ok":true,"data":{"check_id":"...","action":"allow","processing_time_us":...}}
```

Only `"action":"block"` blocks. A missing, broken or replayed envelope is
not an error: the answer is the tenant's `invalid_envelope_action`, or a
stricter one from a rule on request fields (`ip`, `method`, `tenant_id`,
`user_id`), with an `envelope_error` that names the problem. A 4xx means
the request itself is wrong (`401` a bad key, `400` a field, `415` a body
not sent as `application/json`, `422` a `timestamp` more than 10 minutes
from the server's clock).

## After the action: `POST /v1/log`

```sh
curl -sS "$SIGNALGATE_OSS_URL/v1/log" \
  -H @auth.hdr \
  -H "Content-Type: application/json" \
  -d '{"user_id":"user-1","ip":"198.51.100.7","method":"otp_send","timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","envelope":"'"$(bin/signalgate seal --config "$SG_CONFIG")"'"}'
# {"ok":true}
```

The answer is `202`. These events, with the success event
(`"method":"otp_verified"` when the code is right), are what the worker
mines rules from. Each call needs its own envelope: the server accepts an
envelope once.

## Both in one command: `signalgate send`

`send` seals an envelope and posts it as your backend would, then prints
the verdict (or, with `--log`, that the event was accepted). It takes the
API key from `--api-key-file`, else from `SIGNALGATE_API_KEY`, and checks
it offline first.

```sh
export SIGNALGATE_API_KEY="$SIGNALGATE_OSS_API_KEY"
bin/signalgate send --url "$SIGNALGATE_OSS_URL" --config "$SG_CONFIG" --method otp_send
bin/signalgate send --url "$SIGNALGATE_OSS_URL" --config "$SG_CONFIG" --method otp_send --log
```
