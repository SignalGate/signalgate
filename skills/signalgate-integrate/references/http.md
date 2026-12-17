# Any other language: the two HTTP calls

A backend in a language without a SignalGate Open Source client makes the
two data-plane calls itself, for Step 4 of [SKILL.md](../SKILL.md). The
references are
[api/openapi.yaml](https://github.com/SignalGate/signalgate/blob/main/docs/api/openapi.yaml)
and the integration guide's
[Other languages](https://github.com/SignalGate/signalgate/blob/main/docs/integration.md#other-languages).

## The calls

- `POST <URL>/v1/check` before the step and `POST <URL>/v1/log` after it,
  each with the headers `Authorization: Bearer <API key>` and
  `Content-Type: application/json`, and the same JSON body:

  ```json
  {"user_id":"user-1","ip":"198.51.100.7","method":"signup","timestamp":"2026-01-01T12:00:00Z","envelope":"sgo1.…"}
  ```

- `timestamp` is required on the wire: RFC 3339, within 10 minutes of the
  server's clock. `envelope` and `custom` are optional; leave an empty
  envelope out.
- `/v1/check` answers `200` with the verdict in `data.action` and the
  check's id in `data.check_id`. `/v1/log` answers `202`.
- The body is at most 64 KiB.

## The rules every client keeps

- **One check attempt** with one deadline (3000 ms in the clients) that
  covers reading the answer. On a timeout, no connection, a 5xx or a
  malformed answer, fail open: treat it as `allow` and note it in the log.
- **A 3xx or 4xx is an error** of the integration (a bad API key, a base URL
  that is not the server, a bad event, a clock far off): raise it, never
  treat it as an allow.
- **Follow no redirect**, so the API key never reaches another host: a 3xx
  on `/v1/check` raises like a 4xx (the clients' code `REDIRECT_REFUSED`),
  never an allow.
- **An envelope longer than 49,152 bytes**, measured as the JSON encoder
  writes it, is replaced by the fixed oversized envelope: `sgo1.` followed
  by `A`s, 49,153 bytes in all. The server answers it as an envelope it
  could not use, and the request still gets a verdict.
- **Logs go off the request path**, through a bounded queue: retry only
  network errors and 5xx answers, at most 3 times, 200, 400 and 800 ms
  apart, and drop the event on a 3xx or 4xx. A log never fails or delays
  the request. Drain the queue at shutdown.

The client contract in the repository's `testdata/contract/clients/` holds
the exact body for each kind of event and each answer a client must handle.
