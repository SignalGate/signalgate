---
name: signalgate-integrate
description: Wire SignalGate Open Source, a self-hosted anti-abuse engine, into an application. It adds the browser collector to the page, the server-side client for the stack (Python, Node.js, Go, Java, PHP or .NET, and plain HTTP for any other language), a check before the protected step and logs after it, and prints the command that creates the step's flows in shadow mode. Use it when the user asks to protect a free-trial start, a signup, a one-time-code (SMS) send, or a scraped search or listing with SignalGate, or to integrate SignalGate Open Source into their app.
---

# Integrate SignalGate Open Source

You add SignalGate Open Source to the user's application. SignalGate groups
the attempts at one step (a free-trial start, a signup, a one-time-code send,
a search) by device setup, and blocks the setups whose attempts almost never
go on to the next step. Your part is code in the user's application:

- the browser collector on the page, which seals device signals into one
  opaque envelope when the user submits;
- the client for the backend's language, which asks the user's own
  SignalGate server for a verdict before the step and logs the step after it;
- a log of the target: the event that shows a real user went on.

The server, its flows and its rules belong to the user. You print the one
command that creates the step's flows. They start in shadow mode, where
SignalGate records what it would block and blocks nothing.

Everything here comes from the SignalGate repository,
<https://github.com/SignalGate/signalgate>. Its
[integration guide](https://github.com/SignalGate/signalgate/blob/main/docs/integration.md)
is the reference; where it and this skill differ, the guide of the user's
server version wins.

## Rules

1. Never write a secret into code, a committed file or the chat. The API key
   (`sgk_…`) and the admin token (`sga_…`) come from the environment, through
   the app's own configuration if it has one. Never print, log or echo them,
   and never ask the user to paste one. An example environment file gets
   placeholders only.
2. The API key stays in the backend. The page gets only the collector config
   (`sgc1_…`), which is public by design. Pages never call `/v1/check` or
   `/v1/log`.
3. Never run `signalgate admin`, the Compose `cli` service or any request to
   the admin plane (port 8081). Print such commands for the user.
4. Never take a flow live, never add a `block` rule and never change the
   tenant's `invalid_envelope_action`. Going live is the user's decision,
   after shadow mode.
5. Keep the clients' defaults: fail-open stays on. Never catch a client error
   to turn it into an allow, and never turn an outage into a block. Handing
   the error to the framework's error handler (Express 4's `next(err)`) is
   not catching it.
6. Act only on `block`. Pass the envelope through as it came: never parse,
   trim or re-encode it.
7. Change only what the integration needs, in the project's own style, and
   tell the user every file you changed.

## Before you start

The user runs their own SignalGate Open Source server: the repository's
README starts one with Docker Compose, and the
[self-hosting guide](https://github.com/SignalGate/signalgate/blob/main/docs/self-hosting.md)
covers production. Without a server you can still write the integration; the
user starts one before testing it.

The integration needs three values of one tenant:

| Value | Form | Secret | Where it goes | Variable |
|---|---|---|---|---|
| The data-plane URL | `http://localhost:8080` | no | the backend | `SIGNALGATE_OSS_URL` |
| An API key | `sgk_…` | yes | the backend only | `SIGNALGATE_OSS_API_KEY` |
| The collector config | `sgc1_…` | no, public | the page | `SIGNALGATE_COLLECTOR_CONFIG` |

The variable names are the ones the repository's examples use. Tell the user
which commands print the values, and let them set the variables themselves:

```sh
docker compose run --rm cli credentials show                      # Compose: the URL, API key and collector config of the tenant default
signalgate admin api-keys create --name backend --tenant default   # another API key, shown once
signalgate admin collector-config --tenant default                 # the collector config and the script tag
```

- A backend on the Docker host calls `http://localhost:8080`. A backend in a
  container joins the Compose network `signalgate` and calls
  `http://server:8080`.
- In production the operator sets `SIGNALGATE_PUBLIC_URL` to the HTTPS origin
  that browsers reach, and the proxy serves only `/v1/collector/` to
  browsers. Backends call `/v1/check` and `/v1/log` on the internal network.
- Use the client and the collector of the server's release: every component
  of a release carries the same version.

## Step 1: find the stack

| Marker files | Language | Client | Install | Needs |
|---|---|---|---|---|
| `pyproject.toml`, `requirements.txt`, `manage.py` | Python | `signalgate-oss`, import `signalgate_oss` | `pip install signalgate-oss` | Python 3.10 or later |
| `package.json` of a server | Node.js | `@signalgate/oss-node` | `npm install @signalgate/oss-node` | Node.js 20 or later |
| `go.mod` | Go | module `github.com/SignalGate/signalgate/clients/go`, package `signalgate` | `go get github.com/SignalGate/signalgate/clients/go` | Go 1.22 or later |
| `pom.xml`, `build.gradle` | Java | Maven `ai.signalgate:signalgate-oss`, package `ai.signalgate.oss` | from Maven Central, at the release version | Java 17 or later |
| `composer.json` | PHP | Composer `signalgate/signalgate-oss`, namespace `SignalGate\Oss` | `composer require signalgate/signalgate-oss` | PHP 8.1 or later, `ext-curl`, `ext-json` |
| `*.csproj`, `*.sln` | .NET | `SignalGate.Oss` | `dotnet add package SignalGate.Oss` | .NET 10 |
| anything else | any | the two HTTP calls | none | |

Install the client from its registry. Each reference of Step 4 also says
how to install it from a checkout of the repository: do that only if the
user wants a change that no release holds yet.

Also find the web framework, how it derives the client IP behind a proxy
(its trusted-proxy setting), how the app reads its configuration, how its
pages are built (server templates, a bundled front end, Next.js), and how the
process starts and stops. If the runtime is older than the client needs, tell
the user and offer the HTTP calls instead.

## Step 2: choose the step and its target, then ask

Look for the handlers that spend something on a request:

| Step in the code | `method` | Target, the event that shows a real user went on |
|---|---|---|
| a free trial starts, or free credits are granted | `trial_start` | a verification the trial asks for: `otp_verified` (a phone code) or `signup_verified` (the email link); `trial_used` (the trial's first real use, in the browser) only as the bullet below says |
| an account is created | `signup` | `signup_verified` (the email link) or `otp_verified` (a phone code) |
| a one-time code is sent by SMS | `otp_send` | `otp_verified`: the right code is entered |
| a search or listing that bots scrape | `search` | `result_open`: a result is opened |

Explain conversion to the user in these words or close to them:

> SignalGate groups the attempts at a step by device setup and, for each
> group, divides the target events by the step's events. A group whose
> conversion is below 5% (the default) becomes a rule, so the target should
> be an event that most real users reach soon after the step, and bots
> rarely do.

Then ask the user to confirm the handler to protect, the target and the code
where it happens, and the two names. When the code has no trusted-proxy
setting, also ask what sits in front of the app in production: nothing, one
proxy or two. Wait for the answer before you change any code. When several
handlers match, list each with its proposed target and let the user choose
one or more; when unsure, start with the step that costs the most (an SMS, a
trial). Each chosen pair gets its own names, check, logs and protect
command, and its own lines in the Step 7 checklist.

- The names are exact strings: the check, both logs and the protect command
  use the same ones. Each is at most 128 characters, the two differ, and
  neither holds `@`, `://`, `sga_` or `sgk_`.
- The step's name, which the admin commands take, is the method in lower case
  with every run of characters other than a-z and 0-9 turned into one dash,
  and no dash at either end: `otp_send` gives the step `otp-send`. Keep the
  method short enough that this name has at least one letter or digit and at
  most 57 characters (its longest flow name, `<step>-medium`, must fit in
  64); otherwise the protect command needs `--prefix`.
- The target is logged from the same browser, with a fresh envelope. An event
  the backend logs on its own (a webhook, a delivery receipt) has no envelope
  and counts only with the other events that have none. So make the success a
  request from the browser that carries a fresh envelope, a form post or a
  `fetch` POST. When the target is a navigation (an email link, a link to a
  result, a redirect after the step), the page it opens collects an envelope
  and posts it straight away to a route of the app that logs the target.
  That route is part of the integration: tell the user it changes the flow,
  and list it in Step 7.
- A target that the abuse itself reaches catches nothing. A farm that spends
  the free credits from the same browser setup reaches `trial_used` as real
  users do, so its group never falls below the threshold. Before you propose
  `trial_used`, ask the user how the abusers spend the trial. When they spend
  it in the browser, or when real users spend it through an API with no
  page, use a verification the farm rarely completes as the target.
- The flows read the last 96 hours of events by default. If real users reach
  the target less often than 5%, tell the user: every run would trip the
  flows' guard, and
  [Tune a step](https://github.com/SignalGate/signalgate/blob/main/docs/flows-and-rules.md#tune-a-step)
  says how to lower `conversion_threshold`.
- For a search, protect the endpoint that is scraped (the search or listing
  request), never every page. A scraper that skips the collector sends no
  envelope and gets the tenant's `invalid_envelope_action`, `dry_run_block`
  by default, unless a rule on request fields (such as a block on its IP)
  gives a stricter verdict. Each envelope costs the server one RSA
  decryption: a search sends two (its check and its log) and each logged
  `result_open` one more, so the server must be sized for that endpoint's
  traffic
  ([measured capacity](https://github.com/SignalGate/signalgate/blob/main/docs/self-hosting.md#measured-capacity)).
  The integration guide's
  [Scraping](https://github.com/SignalGate/signalgate/blob/main/docs/integration.md#scraping)
  covers this case.

## Step 3: add the collector to the page

The collector, `@signalgate/oss-browser`, reads device signals in the page
and seals them into one opaque envelope (`sgo1.…`). It makes no network call
of its own.

- Call `collect()` when the user submits, never at page load: the server
  takes an envelope only within 5 minutes of `collect()`, and only once.
- Every call returns a fresh envelope. A gated form sends two: `sg_envelope`
  for the check and `sg_envelope_done` for the log after the step. A request
  that is only logged (the target) sends one, `sg_envelope`.
- The envelopes go to the app's own backend with the request, as form fields
  or JSON members of those names. The backend forwards each one unparsed.
- `collect()` needs a secure context: an `https` page, or `localhost`. When
  the collector cannot run, send the request without an envelope: the check
  still answers, with `envelope_error` `ENVELOPE_MISSING`.
- The page reads the collector config from the app's configuration
  (`SIGNALGATE_COLLECTOR_CONFIG`), rendered by the server, so a key rotation
  needs no code change.
- A page the app serves as a static file (Express's `express.static`, say)
  has no template. Serve that page from a route of the app, registered
  before the static files, that fills the config into the page's one
  `<meta name="sg-collector-config">` and escapes it for an attribute. All
  the page's forms read that one tag.

Load it in one of two ways.

**A script tag from the server**, for pages without a bundler.
`signalgate admin collector-config` prints the tag for the server's release,
pinned with Subresource Integrity. The tag is public: ask the user to copy it
into the page template. Leave a visible placeholder comment where the tag
goes; never write the example tag below into the page. The tag defines the
global `SignalGateOSS`:

```html
<!-- the tag collector-config prints -->
<script src="https://sg.example.com/v1/collector/0.1.0.js" integrity="sha384-…" crossorigin="anonymous"></script>

<!-- the config rendered from SIGNALGATE_COLLECTOR_CONFIG, in the template's own syntax -->
<meta name="sg-collector-config" content="{{ collector_config }}">

<form id="signup" method="post" action="/signup">
  <!-- the form's own fields -->
  <input type="hidden" name="sg_envelope">
  <input type="hidden" name="sg_envelope_done">
</form>

<script>
  // Once per page: call protectForm for each form that sends envelopes.
  let sg = null

  // A fresh envelope per call, or '' when the collector cannot run (the script
  // did not load, a malformed config, a page that is not https or localhost).
  async function envelope() {
    try {
      const config = document.querySelector('meta[name="sg-collector-config"]').content
      if (!sg) sg = window.SignalGateOSS.createCollector({ config })
      return await sg.collect()
    } catch (err) {
      return ''
    }
  }

  // names: the envelope fields the form sends, both for a gated step,
  // only sg_envelope for the target.
  function protectForm(form, names) {
    const clicked = document.createElement('input')
    clicked.type = 'hidden'
    form.addEventListener('submit', async (e) => {
      e.preventDefault()
      for (const name of names) form.elements[name].value = await envelope()
      // submit() sends no clicked button: keep its name and value
      if (e.submitter && e.submitter.name) {
        clicked.name = e.submitter.name
        clicked.value = e.submitter.value
        form.appendChild(clicked)
      } else {
        clicked.remove()
      }
      // form.submit may be a control named "submit"; this posts the form without firing this handler again
      HTMLFormElement.prototype.submit.call(form)
    })
  }

  protectForm(document.getElementById('signup'), ['sg_envelope', 'sg_envelope_done'])
</script>
```

- Include the script once per page and call `protectForm` once for each
  form, for example the code send with both names and the code check with
  `['sg_envelope']`.
- With a Content Security Policy, add the SignalGate server's origin to
  `script-src`, and move the page code into a script file if inline script is
  not allowed.
- The tag must be copied again after an upgrade that changed the collector.
  The SRI hash makes the browser refuse a changed script; `SignalGateOSS`
  then stays undefined, and the code above sends the form without envelopes.
- `/v1/collector.js` is an unversioned alias for development: never pin it
  with SRI.

**Bundled from npm**, for a front end with a bundler:
`npm install @signalgate/oss-browser`. Only if the user wants a change that
no release holds yet, build the package in a checkout of the repository
instead (`npm ci && npm run build` in `collector/browser`) and run
`npm install --install-links /path/to/signalgate/collector/browser`.

```js
import { createCollector, CollectorConfigError, SignalGateOSSError } from '@signalgate/oss-browser'

let sg = null

// A fresh envelope per call, or '' when the collector cannot run.
export async function envelope(config) {
  try {
    if (!sg) sg = createCollector({ config }) // throws a CollectorConfigError on a malformed config
    return await sg.collect()
  } catch (err) {
    if (err instanceof CollectorConfigError || err instanceof SignalGateOSSError) return ''
    throw err
  }
}

// On submit:
//   form.set('sg_envelope', await envelope(config))
//   form.set('sg_envelope_done', await envelope(config))
```

Create the collector in the browser only, never during server rendering. In
React or Next.js, follow
[examples/nextjs](https://github.com/SignalGate/signalgate/tree/main/examples/nextjs):
a client component for the form, a page that reads the config per request,
and a route on the Node.js runtime that calls the Node client.

## Step 4: add the client and the two calls

The same rules hold in every language:

1. Build one client per process at startup from `SIGNALGATE_OSS_URL` and
   `SIGNALGATE_OSS_API_KEY`, share it, and close it at shutdown so the queued
   logs are delivered. The app code reads the two variables: the clients
   read no SignalGate variable themselves (the Go, Python and Java clients
   do honour the standard proxy variables `HTTP_PROXY`, `HTTPS_PROXY` and
   `NO_PROXY`). The app then needs both variables to start: say so in
   Step 7. If the project's tests import the module that builds the client,
   give the tests the variables or build the client there with an injected
   transport (Python's `http=` option; each client README names its own).
   Never add a path that skips the check when the variables are missing.
2. Before the step, `check` the step's event with `sg_envelope`. Write the
   verdict's `check_id`, action and failed-open flag to the app's log, at a
   level the app's log configuration emits: explain takes the id, and a
   failed-open check has no id.
3. Act on the verdict:

   | `action` | Do |
   |---|---|
   | `allow` | run the step |
   | `dry_run_block` | run the step: this is shadow mode, the block is recorded and not enforced |
   | `block` | refuse the step (no trial, no SMS, no results), or ask for more proof the app already has |

   Use the client's `isBlock` helper, never a string comparison: an action
   the client does not know passes through and does not block.
4. After the step ran, `log` the same event with `sg_envelope_done`. `log`
   queues the event and returns at once; it never raises.
5. On an outage (a timeout, no connection, a 5xx, a malformed answer)
   `check` returns `allow` marked failed-open, within 3000 ms by default, so
   an outage never blocks traffic. A 4xx raises: a bad API key, a base URL
   that is not the server, a bad event. A 3xx raises too (code
   `REDIRECT_REFUSED`): a redirect is never followed. Let it reach the
   framework's error handler.

Validate the request's own fields with the app's existing validation before
the check. The user id must be present and at most 128 characters, or send a
pseudonymous id such as a SHA-256 hex digest of the normalised email. An
envelope is forwarded only when it is a string of valid Unicode: with a JSON
body, a number or an object is no envelope (in Node.js,
`typeof x === "string" && x.isWellFormed() ? x : undefined`). A request that
fails is the app's own 400: never sent to the check, never an allow.
Otherwise any visitor can make `check` raise.

The event's fields:

- `user_id`, required, at most 128 characters: the account id, or before an
  account exists the email or phone number the form submits (the examples do
  this), or a session id for an anonymous search. It may be pseudonymous.
  It is stored and shown by explain, and the miners use it only to sample
  users when a window holds more rows than the worker's row cap, so give
  each user their own id, never one constant.
- `ip`, required: the end user's address, exactly one IPv4 or IPv6 literal,
  with no zone and no list. Take it from the framework's trusted-proxy
  setting, never from a header your proxy does not set. Behind one proxy
  that appends to `X-Forwarded-For`, the client is the last entry; behind
  two, the second to last; with no proxy in front, anyone can send any
  `X-Forwarded-For`, so use the connection's address. The SignalGate server
  reads `ip` from the body only.
- `method`: the exact name from Step 2.
- `envelope`: the field the page sent, as it came. An empty or absent one is
  left out.
- `custom`: optional, at most 16 keys and 1 KiB of JSON, stored for the
  user's own queries; rules never match it. Leave it out unless the user
  asks, and never put a secret in it.
- `timestamp`: leave it out; the client sets it.

The clients' surface, from the integration guide's
[The clients](https://github.com/SignalGate/signalgate/blob/main/docs/integration.md#the-clients):

| Language | Build once | Event | Check, then act | Log | Shut down |
|---|---|---|---|---|---|
| Python | `Client(url, key)` | `Event(user_id, ip, method, envelope=e)` | `client.check(ev).is_block()` | `client.log(ev)` | `client.close()` |
| Node.js | `new Client({ baseUrl, apiKey })` | `{ userId, ip, method, envelope }` | `(await client.check(ev)).isBlock()` | `client.log(ev)` | `await client.close()` |
| Go | `signalgate.New(url, key)` | `signalgate.Event{UserID, IP, Method, Envelope}` | `client.CheckContext(ctx, ev)`, then `IsBlock()` | `client.Log(ev)` | `client.Close(5 * time.Second)` |
| Java | `Client.builder(url, key).build()` | `Event.builder(userId, ip, method).envelope(e).build()` | `client.check(ev).isBlock()` | `client.log(ev)` | `client.close()` |
| PHP | `new Client($url, $key)` | `new Event($userId, $ip, $method, envelope: $e)` | `$client->check($ev)->isBlock()` | `$client->log($ev)` | `$client->close()`, or the end of the script |
| .NET | `new Client(url, key)` | `new Event(userId, ip, method) { Envelope = e }` | `(await client.CheckAsync(ev, ct)).IsBlock` | `client.Log(ev)` | `await client.CloseAsync()`, or the container's dispose |

A 4xx raises `ServerError` in Python and Node.js, returns a
`*signalgate.ServerError` in Go, and throws `ServerException` in Java, PHP
and .NET. An event the client cannot send (an empty field, text that is not
valid Unicode) raises `ConfigError` (Go `*signalgate.ConfigError`, Java, PHP
and .NET `ConfigException`) without a request.

Each client counts failed-open checks in `check_failed_open_total`, read
with `client.metrics()` (Go and .NET `client.Metrics()`, PHP
`$client->metrics()`).

Read the reference for the stack before you write code: it holds
the install command, a sketch of a gated signup, the target's log and the
shutdown notes.

- [references/python.md](references/python.md)
- [references/node.md](references/node.md)
- [references/go.md](references/go.md)
- [references/java.md](references/java.md)
- [references/php.md](references/php.md)
- [references/dotnet.md](references/dotnet.md)
- [references/http.md](references/http.md), for any other language

## Step 5: log the target

Where the target happens (the right code is entered, the email link is
confirmed, the trial is first used, a result is opened), log one event: the
target as its method, the same user id when it is known, the client IP and
the fresh envelope the page sent with that request. There is no check here.
In Python:

```python
sg.log(Event(phone, client_ip, "otp_verified", envelope=form.get("sg_envelope")))
```

## Step 6: print the protect command

Print the command for the user with their two names. Never run it.

```sh
signalgate admin protect --method signup --target signup_verified
docker compose run --rm cli protect --method signup --target signup_verified   # the same, with the Compose stack
```

Tell the user what it does:

- It creates three flows on the pair, light, medium and high, and all three
  start in shadow mode: their rules answer `dry_run_block`, the app lets the
  request through, and each would-be block is recorded.
- Light mines 5 coarse device fields every 2 minutes, medium 14 fields every
  20 minutes, and high 20 fields every hour. A device group needs at least
  50 events of the two methods before it can become a rule.
- The admin CLI needs the admin token (`SIGNALGATE_ADMIN_TOKEN` or
  `SIGNALGATE_ADMIN_TOKEN_FILE`), which only the user handles; the Compose
  `cli` service already has it.
- Going live is a later decision of theirs:
  [Shadow mode and going live](https://github.com/SignalGate/signalgate/blob/main/docs/flows-and-rules.md#shadow-mode-and-going-live).

## Step 7: finish with a checklist

End with a short list for the user:

- **What changed:** each file, the variables to set (`SIGNALGATE_OSS_URL`,
  `SIGNALGATE_OSS_API_KEY`, `SIGNALGATE_COLLECTOR_CONFIG`), where the client
  IP comes from, and the proxy setting it assumes, and, with the script tag,
  the line to copy from `collector-config`.
- **Test it in shadow mode:**
  1. Run the protect command, set the variables, with the script tag paste
     the tag `collector-config` prints, start the app, and submit the form
     from a browser on `https` or `localhost`.
  2. The app's log shows each check's `check_id` and action: `allow`, or
     `dry_run_block` once a rule matches (or when the envelope is missing,
     with the default `invalid_envelope_action`). A `dry_run_block` with
     `envelope_error` `ENVELOPE_MISSING` means the page sent no envelope (the
     tag is missing, or the collector could not run): the verdict comes from
     the missing envelope, not from a rule, even when explain also lists a
     rule on request fields that matched.
  3. `signalgate admin explain <check_id>` (with Compose,
     `docker compose run --rm cli explain <check_id>`) shows the verdict, an
     envelope error if there was one, and the matched rules. A check is
     readable a few seconds after its answer; until then explain answers
     `NOT_YET_VISIBLE`.
  4. `signalgate admin status` shows the server's readiness, sink and rule
     counts. After the flows' first runs,
     `signalgate admin protect status <step>` shows each flow's last run, its
     rules and the share of events it would block.
  5. The app's log shows no `envelope_error` warning from the client and no
     failed-open check, and the client's `check_failed_open_total` (its
     metrics method) stays at zero: a wrong host or port fails open quietly.
     A failed-open check has no `check_id`, so explain cannot read it.
- **Read next:** the integration guide's
  [Checklist](https://github.com/SignalGate/signalgate/blob/main/docs/integration.md#checklist),
  [Flows and rules](https://github.com/SignalGate/signalgate/blob/main/docs/flows-and-rules.md),
  and [Troubleshooting](https://github.com/SignalGate/signalgate/blob/main/docs/troubleshooting.md),
  which maps every error code to its fix.
