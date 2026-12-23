# @signalgate/oss-browser

The browser collector of SignalGate Open Source. It reads device signals in
the page (13 detectors: `canvas`, `gpu`, `timezone`, `fonts`, `user_agent`,
`user_agent_high_entropy`, `audio`, `webrtc`, `navigator`, `screen`,
`connection`, `battery`, `storage`), maps them to the server's field names
and seals them into one opaque `sgo1.` envelope. Your page sends the envelope
to your backend with the request; your backend forwards it unparsed to the
SignalGate server.

Install it with `npm install @signalgate/oss-browser`. The
[integration guide](../../docs/integration.md) covers the npm package and the
script tag, SRI and upgrades, and
[troubleshooting](../../docs/troubleshooting.md) maps the collector's errors
to their fixes.

```js
import { createCollector, SignalGateOSSError } from '@signalgate/oss-browser'

const sg = createCollector({ config: 'sgc1_…' }) // your tenant's collector config

let envelope
try {
  envelope = await sg.collect() // "sgo1.…", fresh on every call
} catch (err) {
  // SignalGateOSSError: send the request without an envelope
}
```

The script build defines the global `SignalGateOSS`
(`SignalGateOSS.createCollector({ config })`).

## Options

| Option | Default | Meaning |
|---|---|---|
| `config` | required | The `sgc1_…` collector config your server prints. It is public: a public key and your tenant's public `collector_id`. |
| `stunServers` | `[]` | STUN URLs (`stun:host:port`) for the WebRTC detector's public address. With none, the collector contacts no third party. |
| `cache` | `true` | Reuse the fields of the last complete detector run from `sessionStorage` (key `sgoss:v1:fp`) for 30 minutes, or `{ ttlMs }`; `false` turns it off. Only the fields are stored, never an envelope. |
| `detectors` | all | The detectors to run, by name. |
| `debug` | `false` | Log detector failures and the collected fields to the console. |

`createCollector` throws a `TypeError` for a malformed option. It checks the
config completely before it returns, as the server reads it (the key must be
RSA-2048 with an odd public exponent from 3 to 2^31-1, and its id the first
8 bytes of its SHA-256; a config of another version says so), and it never
touches the network.

## What `collect()` does

1. Runs the detectors concurrently, each against a deadline (1 s; WebRTC
   ends itself after 5 s). A detector that throws or misses its deadline
   drops only its own fields, and such a run is not cached, so `collect()`
   always settles.
2. Keeps the field-table names only, each with a value of its type and,
   for a number, within the range of its column (a value the server would
   refuse costs that field, not the envelope).
3. Builds `{"cid", "ts", "nonce", "fp"}`: the config's `collector_id`, the
   time in milliseconds, a fresh 16-character nonce and the fields.
4. gzips it with `CompressionStream`, or keeps the raw text when the browser
   has none.
5. Encrypts it with a fresh AES-256-GCM key (the AAD binds the key id) and
   wraps the key with RSA-OAEP-SHA256 for the config's public key.

It rejects only with a `SignalGateOSSError` whose `code` is
`CRYPTO_UNAVAILABLE` (no `crypto.subtle`: the page must be served over
`https`, or from `localhost`) or `ENCRYPT_FAILED`, and names the cause in the
console once.

The envelope keeps the signals out of your logs and makes a captured
envelope single-use. It does not prove that a browser produced it: the
config is public, so anyone can seal envelopes. Detection comes from the
rules the server learns from your traffic.

## Development

```sh
npm ci
npm test          # vitest (on Node 25 and later: NODE_OPTIONS=--no-webstorage npm test)
npm run typecheck
npm run build     # dist/index.mjs, dist/index.js, dist/index.iife.js
npm run vectors   # rewrite ../../testdata/contract/envelope/collector.v1.json
```

The tests read the server's field table and envelope fixtures from this
repository by relative path, and the envelopes `npm run vectors` writes are
opened by the server's Go tests.

The `signalgate` binary embeds `dist/` (`embed.go`, Go package
`github.com/SignalGate/signalgate/collector/browser`), and `signalgate serve`
serves the IIFE at the versioned URL `/v1/collector/<X.Y.Z>.js` (cacheable
for a year, from any origin) and at the unversioned `/v1/collector.js` (for
development; revalidated on every load, never pinned with SRI); without a
build both answer `503 COLLECTOR_NOT_BUILT`;
`make collector` at the repository root first runs `make collector-clean`,
which empties `dist/` but for `dist/.gitkeep` and removes every dotfile but
`.gitkeep` and every empty directory from `previous/`, then runs
`npm ci && npm run build` here. `dist/` is gitignored except
`dist/.gitkeep`, which keeps the Go module building without Node and which
the build keeps. `previous/` is the slot for the previous minor's last patch
(`previous/<X.Y.Z>.js`), filled at release from 0.2 on and empty for 0.1.
Both directories are embedded whole. The binary refuses any other file in
`previous/` (`signalgate version --require-collector` names it); one in
`dist/` is embedded and never served.

## Script tag and upgrades

The server prints a script tag for its versioned URL with the build's
`sha384` (`integrity="sha384-…" crossorigin="anonymous"`). A binary serves
its own build for its own version and for every earlier patch or
pre-release of its minor, and the previous minor's last patch for that
patch's version. The hash keeps a tag safe when a patch changed the
collector: the browser refuses the changed script instead of running it. So
copy the tag again after an upgrade that changed the collector, and before
the next minor upgrade.
