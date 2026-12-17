# SignalGate Open Source — PHP client

[![PHP 8.1+](https://img.shields.io/badge/php-8.1+-blue.svg)](https://www.php.net/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Thin HTTP client for a SignalGate Open Source server. Embed it in your backend
to call the data plane of the server you run: `POST /v1/check` (a synchronous
verdict) and `POST /v1/log` (telemetry). The client does **no crypto**: the
envelope is the opaque `sgo1.…` string the browser collector
(`collector/browser` in this repository, `@signalgate/oss-browser`) produces,
and the client forwards it verbatim.

The client calls only the base URL you pass to `new Client`. There is no
default host, the library reads no SignalGate environment variable, and it
follows no redirect, so the API key is never sent anywhere else.

The [integration guide](../../docs/integration.md) covers the two calls,
verdicts and fail-open, the browser collector and all six clients;
[troubleshooting](../../docs/troubleshooting.md) maps each error to its fix.

## Install

The Composer package is `signalgate/signalgate-oss` and the namespace is
`SignalGate\Oss`. Its version is the SignalGate Open Source release version
(`Constants::SDK_VERSION`). Install it from Packagist:

```bash
composer require signalgate/signalgate-oss
```

It needs PHP 8.1 or later with `ext-curl` and `ext-json` and has no other
dependency: HTTP is libcurl, logging is `error_log()` unless you pass a logger
(any PSR-3 logger is taken, with no package needed for it), and the JSON is
PHP's own. Packagist reads the package from
[SignalGate/signalgate-oss-php](https://github.com/SignalGate/signalgate-oss-php),
a mirror of this directory that each release updates and tags.

Until the first release the version is `0.0.0` and the package is on no
registry: install it from a checkout of this repository, as a path
repository of your project's `composer.json`:

```json
{
    "repositories": [
        {"type": "path", "url": "../signalgate/clients/php", "options": {"symlink": false}}
    ],
    "require": {
        "signalgate/signalgate-oss": "@dev"
    }
}
```

The `@dev` takes the version Composer gives the checkout (`dev-main` on the
main branch, or a release's tag) at any project's `minimum-stability`; a
plain `*` would accept only a stable version, which a branch never is. With
`"symlink": false` Composer copies the package (its sources, README and legal
files, never its tests or a `vendor/` of its own) into your `vendor/`.

## Quickstart

`check` and `log` are **two calls at two points in your funnel**, not two ways
to send one event:

- **`check` — before the action you are gating.** Synchronous; returns a
  verdict you act on. The server records the check.
- **`log` — after the action completes.** Fire-and-forget telemetry; no
  verdict. These are the events the worker mines rules from.

A complete example (the repository's tests lint it and run its gate against a
stub server):

```php
<?php

declare(strict_types=1);

use SignalGate\Oss\Client;
use SignalGate\Oss\Event;

/**
 * Gates one signup. $clientIp comes from your framework's trusted-proxy
 * setting; $envelope is the collector's sgo1 string for this step (null if
 * it could not run), $doneEnvelope the one it made for the completed step.
 */
function signup(Client $client, string $email, string $clientIp, ?string $envelope, ?string $doneEnvelope): bool
{
    $event = new Event($email, $clientIp, 'signup', envelope: $envelope, custom: ['plan' => 'free']);

    // 1. Before the gated action: get a verdict and act on it. A
    // ServerException is a broken integration (a bad API key, a base URL
    // that is not your server, a bad event): let it surface, do not treat
    // it as an allow.
    $verdict = $client->check($event);
    if ($verdict->isBlock()) {
        return false;
    }

    createTheAccount($email); // your protected action

    // 2. After the action completes: log it, with its own envelope. The
    // success event, signup_verified, is logged by the later step that
    // confirms the account.
    $client->log(new Event($email, $clientIp, 'signup', envelope: $doneEnvelope));
    return true;
}

function createTheAccount(string $email): void
{
    // ...
}

$client = new Client(
    (string) getenv('SIGNALGATE_OSS_URL'),     // e.g. http://localhost:8080
    (string) getenv('SIGNALGATE_OSS_API_KEY'), // an sgk_ key issued by your server
);
// Route each signup to signup($client, ...). The log queue is delivered by
// close(), or when the script ends.
$client->close();
```

The example reads the server URL and API key from environment variables in
application code; the library itself never does. You can call `log` on its
own for actions you are not gating.

> **One envelope per call.** The server's replay guard accepts an envelope
> once: a second check with the same envelope gets `envelope_error`
> `REQUEST_REJECTED`, and a second log is answered 202 but not stored. Give
> each call an envelope the collector made for it.

## How PHP delivers the log

PHP runs no background work: `log()` only encodes and queues the event;
`close()`, `flush()`, the destructor or shutdown function delivers the queue
within one deadline (five times `logTimeoutMs`, 5 s by default, or the
seconds you pass).

The events go over curl_multi, at most eight at once, once an attempt alone
has opened a connection and resolved the name (curl_multi's release would
wait for a lookup the deadline cut off), so a queue of up to nine costs
about two round trips. An attempt that reuses a kept-alive connection
resolves no name, so a delivery that finds one kept sends up to eight logs
one after another on it, a round trip each. A larger one sends its first log
on it, then opens one new connection, alone, so the rest go eight at a time;
if it cannot open that connection (its name lookup stalls, say), they go one
after another on the kept one. Attempts end by about the deadline; none
begins after it.

Under php-fpm, call `fastcgi_finish_request()` once the response is complete;
in a long-running process, call `flush()` after each unit of work.

A `close()` or `flush()` during a delivery returns at once; the delivery
sends what is logged meanwhile, and a `close()` ends it as a close. A
`close()` inside `log()` can leave that event queued, neither sent nor
dropped. A signal handler fails while PHP loads a class it needs: use the
client, transport and logger first. The shutdown function overtakes a
delivery suspended in a Fiber; resuming it can end an event twice. Fork
outside `flush()` and `close()`; the child's client starts empty.

### After a fatal error

What a fatal error or an `exit()` inside `flush()` or `close()` cuts off
stays queued for the shutdown function. After an out-of-memory error, it
raises `memory_limit` 8 MiB above the larger of the exhausted limit and
memory in use, up to PHP 8.5's `max_memory_limit`, keeping `-1` or a higher
byte limit. The queue can still be lost:

- with a client freed after a fatal error or an `exit()` in its delivery:
  keep it long-lived;
- where PHP ends at an out-of-memory error: past the hard memory limit, on
  deb.sury.org's PHP 8.1 from 8.1.34-9, and on some builds at runaway
  recursion;
- where the raise is refused (`php_admin_value[memory_limit]`, `ini_get` or
  `ini_set` disabled), or an earlier shutdown function fails, exits or
  clears or replaces the last error (`error_get_last()`);
- on builds that stop at the allocation (php.net's 8.1; releases before
  8.2.35, 8.3.36, 8.4.27, 8.5.12), where an out-of-memory error leaves no page
  free or hits a client's first call;
- after a time-limit error, past `hard_timeout` (2 s by default; ZTS builds
  have no hard timeout: the close deadline alone bounds delivery).

There, only an earlier `flush()` or `close()` delivers: flush after each unit
of work, and before work that may exhaust memory.

## The event

The rules every client shares are in the integration guide's
[The event](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#the-event) and, for the envelope's size,
[Passing the envelope through](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#passing-the-envelope-through).

`new Event($userId, $ip, $method, timestamp: …, envelope: …, custom: …)`:

| Member | Type | Rule |
|---|---|---|
| `userId` | `string` | required |
| `ip` | `string` | required |
| `method` | `string` | required |
| `timestamp` | `DateTimeInterface`, `string` or `null` | optional; null is now; a time is sent as UTC RFC 3339 with milliseconds whatever its zone |
| `envelope` | `?string` | optional; null or empty is left out |
| `custom` | `array`, `stdClass` or `null` | optional; null is left out, `[]` is sent as `{}` |

The `custom` array's values are
`null`, `bool`, `int`, a finite `float`, a UTF-8 `string`, an array, a
`stdClass` or a `JsonSerializable`. An array with string keys is a JSON
object and a list is a JSON array; write a nested empty object as
`new \stdClass()` (or `(object) []`), since a nested `[]` is an empty array.
Integers keep every digit, and a float is written with the host's
`serialize_precision`; PHP's default, `-1`, writes the shortest form that
reads back as the same value. A missing `userId`, `ip` or `method`, text
that is not valid UTF-8, a top-level `custom` that is a list, or a value JSON
cannot hold (`NAN`, a resource, a closure, an object of another class, an
enum, an object that holds itself) makes `check` throw a `ConfigException`
without a request, and `log` drop the event. The message
names the member or the type, never the value.

The client measures the envelope as the body carries it: the JSON string's
content as the client writes it, escapes included (a NUL is six bytes, U+2028
three).

## The verdict

The rules every client shares are in the integration guide's
[Verdicts](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#verdicts).

`check` returns a `CheckResult` with read-only properties:

| Property | Meaning |
|---|---|
| `checkId` | the server's UUIDv7 id of the check (for the admin plane's explain route); null when the client failed open |
| `action` | `allow`, `dry_run_block` or `block` (or an action of a later server) |
| `isBlock()` | true for `block` alone |
| `envelopeError` | the server's code for an envelope it could not use, else null |
| `processingTimeUs` | the server's processing time, or null |
| `requestId` | the answer's `X-Request-Id`, or null |
| `failedOpen` | the client made this allow up because the server gave no verdict |

The constants are `Constants::ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK` and
`ACTION_BLOCK`.

## Fail-open and errors

The rules every client shares are in the integration guide's
[Errors and fail-open](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#errors-and-fail-open) and, for the check's one attempt,
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour).

`check` makes one attempt, never retried, within 3000 ms: one deadline that
covers resolving the host name, connecting (a TLS handshake and a proxy
tunnel included), waiting for the answer and reading its body. With fail-open
on (the default), an outage returns an allow with `failedOpen` true.
`failOpen: false` throws the error instead.

```php
try {
    $verdict = $client->check($event);
} catch (\SignalGate\Oss\ServerException $e) {
    // $e->statusCode, $e->errorCode, $e->serverMessage, $e->requestId, $e->details, $e->hint
    throw new \RuntimeException('signalgate refused the check: ' . $e->getMessage(), 0, $e);
}
```

A 401, a 404 and a refused redirect carry the hint
*"is base_url your SignalGate Open Source server?"* in `$e->hint`, and
`$e->getMessage()` ends with it. `$e->details` lists the fields a 400 names
(`Detail` objects with `field`, `issue` and `message`), and `$e->getCode()` is
the HTTP status.

The exceptions all extend `ClientException` (a `RuntimeException`):
`ConfigException` (bad configuration, an event that cannot be sent, or a
closed client), `CheckTimeoutException`, `NetworkException` and
`ServerException`, whose subclass `MalformedResponseException` (code
`MALFORMED_RESPONSE`) is a malformed 2xx. `errorType()` gives the error's type
name, as the DEBUG line's `error_type` shows it (`ConfigError`,
`TimeoutError`, `NetworkError`, `ServerError`, `MalformedResponse`, the same in
every client).

## The log queue

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under `log` and `close`.

After `close(?float $timeoutS = null)`, `check` throws a `ConfigException`.

## Configuration

`new Client($baseUrl, $apiKey, …)` with named arguments for the options.
`baseUrl` must be an absolute `http` or `https` URL with a host and without
user info, query or fragment; a path prefix is kept (for a server behind a
reverse proxy at a sub-path) and trailing slashes are stripped. A `baseUrl`
that holds an `@` anywhere is refused, since a password whose `/`, `?` or `#`
is not escaped ends the host early and would leave the user name as the host;
write an `@` of a path as `%40`. A host name with a `:` outside the brackets
of an IPv6 address or with other characters than letters, digits, hyphens,
dots and `_`, a port above 65535, a space, a control character, a backslash and
any character outside ASCII (write an international name in its `xn--` form)
are refused too. `apiKey` must be non-empty visible ASCII. No error message
repeats the URL, any part of it (the scheme included) or the key.

```php
$client = new Client('http://localhost:8080', $apiKey,
    checkTimeoutMs: 3000,
    logTimeoutMs: 1000,
    logQueueCapacity: 10000,
    logMaxRetries: 3,
    logRetryBaseMs: 200,
    failOpen: true,
);
```

| Option | Default | Meaning |
|---|---|---|
| `checkTimeoutMs` | `3000` | the deadline of one check, the answer's body included (an `int`, 1 to 2147483647) |
| `logTimeoutMs` | `1000` | the deadline of each log attempt, the answer's body included (1 to 2147483647) |
| `logQueueCapacity` | `10000` | the bounded log queue (at least 1) |
| `logMaxRetries` | `3` | retries after the first attempt (so 4 attempts; at least 0) |
| `logRetryBaseMs` | `200` | the backoff base (200, 400, 800 ms; at most 60 s a wait) |
| `failOpen` | `true` | on an outage `check` returns an allow marked `failedOpen` |
| `transport` | `HttpTransport` | inject a `Transport` (tests); the client never closes it |
| `logger` | `new ErrorLogLogger()` | a `SignalGate\Oss\Logger` or any `Psr\Log\LoggerInterface` |

Every option has its type checked: a wrong type or a value out of bounds is a
`ConfigException` naming the option, and a misspelt name is PHP's own error.
The client reads at most 64 KiB of an answer (`Constants::MAX_ANSWER_BYTES`):
a longer 2xx is malformed and fails open, a longer 5xx fails open on `check`
and is retried on `log` like any 5xx, and a longer 4xx gives a
`ServerException` with an empty code. A 3xx of any length is a
`ServerException` with the code `REDIRECT_REFUSED`. It asks for
`Accept-Encoding: identity` and inflates nothing, keeps no cookie, reads no
`.netrc`, and speaks HTTP/1.1.

### Proxies, TLS and the network

libcurl reads the proxy variables itself: `http_proxy` (in lower case only:
the upper-case name is what a CGI request's `Proxy` header becomes) for an
http server, `HTTPS_PROXY` or `https_proxy` for an https one, `ALL_PROXY` for
both, and `NO_PROXY` for the hosts reached directly. Windows does not tell
`HTTP_PROXY` from `http_proxy`, so there, in a CGI request (`REQUEST_METHOD`
in the process's environment, as under `php-cgi.exe` in CGI mode; FastCGI
leaves it out), the client reaches an http server with no proxy at all. With
`clear_env = yes` (php-fpm's default) the pool's workers see no proxy
variable unless the pool sets `env[...]`. A proxy URL may carry user info and
may be a `socks5://` one; libcurl uses both. TLS is libcurl's, verified
against PHP's `curl.cainfo` or the system's store; there is no option to
change or skip verification.

A name that resolves to both IPv6 and IPv4 addresses is connected with
libcurl's own family race: the other family starts 300 ms after the first,
within the one deadline, so a server whose IPv6 path drops packets is reached
over IPv4.

The name lookup is within the deadline too, on PHP 8.3 and later built
against libcurl 7.87 or later (where `defined('CURLOPT_QUICK_EXIT')`; any
other build has the PHP 8.1 and 8.2 gap below): libcurl
resolves on a thread of its own (or with c-ares: `curl_version()['features']`
has `CURL_VERSION_ASYNCHDNS`, as the common builds do), and the client sets
`CURLOPT_QUICK_EXIT`, so a lookup the deadline cut off is left to end on its
thread, and a resolver that does not answer delays neither `check` nor
`close`. PHP 8.1 and 8.2 cannot set it: there libcurl's threaded resolver
(c-ares needs no thread) waits for that lookup before the attempt ends,
so a check against a name whose resolver does not answer fails open only
when the system gives up on the name (about 5 s for a `.local` name on
macOS; glibc allows 5 s a try, two tries per name server), and `close` and
`flush` wait as long. Where that matters on those releases, give the
server's address, or a name in `/etc/hosts`. A libcurl built to resolve
synchronously does not bound the lookup at all.

Each check opens a connection of its own and closes it after the answer
(the DNS cache and the TLS sessions are kept): libcurl would otherwise send a
request again, unseen and with the same `X-Request-Id`, when a kept-alive
connection it reuses turns out closed before any answer, and a check the
server had read would then be refused as a replay, answered with the
tenant's invalid-envelope action and stored twice.

Logs reuse kept-alive connections idle for less than 30 s, under the
server's 60 s idle timeout (PHP 8.1 cannot set it: libcurl's 118 s holds
there). On PHP 8.5 and later, in the CLI or where pcntl is not loaded, the
process keeps them across requests, shared by its clients
(`curl_share_init_persistent`); a web SAPI with pcntl, and PHP before 8.5,
keep them per client. The process's pool keeps up to eight idle
connections, so clients of different servers in one process take turns in
it. A queue's delivery opens at most eight while the server keeps them open.
A child of `pcntl_fork` opens connections of its own and never sends a
request on its parent's. Over HTTPS, though, the child's libcurl sends a TLS
close on the connections it inherited when it lets go of the parent's share
(on PHP 8.5 and later in the CLI when the child exits normally; elsewhere at
its first check or log through the parent's client, or else when it exits
normally), so the parent loses them: its next log opens a new connection,
and a log it has in flight on one of them at that moment can fail or be sent
again, as described next.
When a reused connection turns out closed before any answer, libcurl sends
the log again on a new connection, with the same `X-Request-Id`: if the
server had read the first copy, it answers 202, stores nothing and counts it
in `envelopes_rejected_total`; a log with no envelope, or one that does not
open, is then stored twice.

Since each check costs a new connection, whose local port then waits 60 s in
`TIME_WAIT` on Linux, one host with Linux's defaults (ports 32768 to 60999)
makes about 470 checks a second to one server address. Above that, set
`net.ipv4.tcp_tw_reuse = 1` (with `net.ipv4.tcp_timestamps` on, the default)
or widen `net.ipv4.ip_local_port_range`.

On Windows a refused connect fails only after the system has retried the
SYN, 1 to 2 s later, depending on the libcurl the PHP build carries (on
Windows Server 2025, 1.07 s with PHP 8.5 and over 2 s with PHP 8.1). So on
Windows, where `localhost` gives `::1` first, `http://localhost:<port>` to
a server listening on `127.0.0.1` alone (the server's default address)
waits libcurl's 300 ms before it tries IPv4, on every check, since each
check opens a connection of its own, and a check timeout under about
300 ms then fails open: name such a server `http://127.0.0.1:<port>`.

## Logging

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Logging.

The client writes to the logger given to `logger`, else to an
`ErrorLogLogger`, which writes `<LEVEL> <line>` through PHP's `error_log()`
from WARNING up (the SAPI's error log, or standard error for the CLI). Pass
`new ErrorLogLogger('info')` to see the INFO line too: a client built for
every request of a php-fpm pool would write it on every request. Like the
counters, the once-only warnings last as long as the client: under php-fpm,
one request. Each line is
`signalgate-oss: <message> key=value …`, and the context array carries the
same attributes.

To silence the client, pass
`logger: new DiscardLogger()`. No dump of the client or its transport
(`var_dump`, `print_r`, `var_export`, an array cast) shows the API key, and
both refuse to be serialised or cloned. Once the client is built, no function
that can throw is given the key, so no stack trace of a request's exception
holds it among its arguments, on any PHP version. `#[\SensitiveParameter]`
keeps the key and the base URL (which may hold a password) out of a stack
trace's arguments on PHP 8.2 and later. PHP 8.1 ignores the attribute: there,
with `zend.exception_ignore_args` off, a trace of an exception thrown while
the client is built records the key and the base URL, and one of a request
records its URL, so keep that setting on (its production value).

## Metrics

The counters, with their labels and when each is counted, are in the
integration guide's [Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Counters.

```php
$m = $client->metrics();
$m->get('check_failed_open_total');
$m->get('log_dropped_total', ['reason' => 'queue_full']);
$flat = $m->snapshotFlat(); // every counter, e.g. 'log_dropped_total{reason="closed"}' => 1
```

The counters live as long as the
client: under php-fpm that is one request, so read the server's own metrics
for the totals, or push `snapshotFlat()` to your metrics system.

## User-Agent

The headers every client sends are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Headers.
Every request carries `User-Agent: signalgate-oss-php/<version> (php/<PHP_VERSION>; <os>)`.

## Tests

The PHP client's row of CONTRIBUTING's [Build and test](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/CONTRIBUTING.md#build-and-test) says what to install and how to run its tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
