# SignalGate Open Source — Java client

[![Java 17+](https://img.shields.io/badge/java-17+-blue.svg)](https://openjdk.org/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Thin HTTP client for a SignalGate Open Source server. Embed it in your backend
to call the data plane of the server you run: `POST /v1/check` (a synchronous
verdict) and `POST /v1/log` (asynchronous telemetry). The client does **no
crypto**: the envelope is the opaque `sgo1.…` string the browser collector
(`collector/browser` in this repository, `@signalgate/oss-browser`) produces,
and the client forwards it verbatim.

The client calls only the base URL you pass to `Client.builder`. There is no
default host, the library reads no SignalGate environment variable, and it
follows no redirect, so the API key is never sent anywhere else.

The [integration guide](../../docs/integration.md) covers the two calls,
verdicts and fail-open, the browser collector and all six clients;
[troubleshooting](../../docs/troubleshooting.md) maps each error to its fix.

## Install

The Maven coordinates are `ai.signalgate:signalgate-oss` and the
package is `ai.signalgate.oss`. Its version is the SignalGate Open
Source release version (`Constants.SDK_VERSION`). Depend on it from Maven
Central:

```xml
<dependency>
  <groupId>ai.signalgate</groupId>
  <artifactId>signalgate-oss</artifactId>
  <version>0.1.0</version>
</dependency>
```

or, with Gradle, `implementation("ai.signalgate:signalgate-oss:0.1.0")`.

It needs Java 17 or later and has no runtime dependency: HTTP is the JDK's
`java.net.http`, logging is `java.lang.System.Logger`, and the JSON is the
client's own. The jar names the automatic module `ai.signalgate.oss`.

Until the first release the version is `0.0.0` and the package is on no
registry: build it from a checkout of this repository, either into your
local Maven repository (`cd clients/java && mvn -B -s maven-settings.xml
install`, then depend on version `0.0.0`) or as a jar
(`mvn -B -s maven-settings.xml package` writes
`target/signalgate-oss-0.0.0.jar`) on your classpath. `maven-settings.xml` is
an empty settings file, so a settings file of your own (mirrors, profiles,
servers) never applies to this build.

## Quickstart

`check` and `log` are **two calls at two points in your funnel**, not two ways
to send one event:

- **`check` — before the action you are gating.** Synchronous; returns a
  verdict you act on. The server records the check.
- **`log` — after the action completes.** Fire-and-forget telemetry; no
  verdict. These are the events the worker mines rules from.

A complete example (the repository's tests compile it and run its gate against
a stub server):

```java
import ai.signalgate.oss.CheckResult;
import ai.signalgate.oss.Client;
import ai.signalgate.oss.Event;
import java.util.Map;

public final class SignupGate {
    private final Client client;

    public SignupGate(Client client) {
        this.client = client;
    }

    /**
     * Gates one signup. clientIp comes from your framework's trusted-proxy
     * setting; envelope is the collector's sgo1 string for this step (null if
     * it could not run), doneEnvelope the one it made for the completed step.
     */
    public boolean signup(String email, String clientIp, String envelope, String doneEnvelope) {
        Event event = Event.builder(email, clientIp, "signup")
                .envelope(envelope)
                .custom(Map.of("plan", "free"))
                .build();

        // 1. Before the gated action: get a verdict and act on it. A
        // ServerException is a broken integration (a bad API key, a base URL
        // that is not your server, a bad event): let it surface, do not treat
        // it as an allow.
        CheckResult verdict = client.check(event);
        if (verdict.isBlock()) {
            return false;
        }

        createTheAccount(email); // your protected action

        // 2. After the action completes: log it, with its own envelope. The
        // success event, signup_verified, is logged by the later step that
        // confirms the account.
        client.log(Event.builder(email, clientIp, "signup")
                .envelope(doneEnvelope)
                .build());
        return true;
    }

    private void createTheAccount(String email) {
        // ...
    }

    public static void main(String[] args) {
        try (Client client = Client.builder(
                        System.getenv("SIGNALGATE_OSS_URL"), // e.g. http://localhost:8080
                        System.getenv("SIGNALGATE_OSS_API_KEY")) // an sgk_ key issued by your server
                .build()) {
            SignupGate gate = new SignupGate(client);
            // Start your HTTP server here and route each signup to
            // gate.signup(...); the try block ends at your shutdown.
            System.out.println("ready: " + gate);
        } // close() drains the log queue
    }
}
```

The example reads the server URL and API key from environment variables in
application code; the library itself never does. You can call `log` on its
own for actions you are not gating. Build one client, share it between
threads, and close it at shutdown: no shutdown hook does it for you.

> **One envelope per call.** The server's replay guard accepts an envelope
> once: a second check with the same envelope gets `envelope_error`
> `REQUEST_REJECTED`, and a second log is answered 202 but not stored. Give
> each call an envelope the collector made for it.

## The event

The rules every client shares are in the integration guide's
[The event](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#the-event) and, for the envelope's size,
[Passing the envelope through](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#passing-the-envelope-through).

`Event.builder(userId, ip, method)` with optional `timestamp(...)`,
`envelope(...)` and `custom(...)`, then `build()`.

| Member | Type | Rule |
|---|---|---|
| `userId` | `String` | required |
| `ip` | `String` | required |
| `method` | `String` | required |
| `timestamp` | `Instant`, `OffsetDateTime`, `ZonedDateTime` or `String` | optional; none is now |
| `envelope` | `String` | optional; null or empty is left out |
| `custom` | `Map<String, ?>` | optional; null is left out, an empty map is sent as `{}` |

There is no `LocalDateTime` overload: a time without its offset could be any
instant, so pass an `Instant` or a time with its zone.

The `custom` map's values are `null`, `String`, `Boolean`, the JDK's numbers
(`Integer`, `Long`, `Short`, `Byte`, `BigInteger`, `BigDecimal`, a finite
`Double` or `Float`), a `List` or another such map with string keys. Integers
keep every digit, and a `Double` or `Float` is written as `Double.toString` or
`Float.toString` writes it. On JDK 19 and later it has the fewest significant
digits that read back as the same value, or two where one would do and two are
closer (`0.1`, `4.9E-324` for `Double.MIN_VALUE`, never a widened
`0.10000000149011612`); on JDK 17 and 18 it reads back as the same value but
can carry more digits. A missing `userId`, `ip` or `method`, text that is not
valid Unicode (a lone surrogate), or a `custom` value JSON cannot hold (a
`Set`, an array, `NaN`, a map that holds itself) makes `check` throw a
`ConfigException` without a request, and `log` drop the event. The message
names the member or the type, never the value.

The client measures the envelope as the body carries it: the JSON string's
content as the client writes it, escapes included (a NUL is six bytes, U+2028
three).

## The verdict

The rules every client shares are in the integration guide's
[Verdicts](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#verdicts).

`check` returns a `CheckResult`:

| Accessor | Meaning |
|---|---|
| `checkId()` | the server's UUIDv7 id of the check (for the admin plane's explain route); null when the client failed open |
| `action()` | `allow`, `dry_run_block` or `block` (or an action of a later server) |
| `isBlock()` | true for `block` alone |
| `envelopeError()` | the server's code for an envelope it could not use, else null |
| `processingTimeUs()` | the server's processing time, or null |
| `requestId()` | the answer's `X-Request-Id`, or null |
| `failedOpen()` | the client made this allow up because the server gave no verdict |

The constants are `Constants.ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK` and
`ACTION_BLOCK`.

## Fail-open and errors

The rules every client shares are in the integration guide's
[Errors and fail-open](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#errors-and-fail-open) and, for the check's one attempt,
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour).

`check` makes one attempt, never retried, within 3000 ms: one deadline that
covers asking the proxy selector, resolving the host name, connecting (a TLS
handshake and a proxy tunnel included), waiting for the answer and reading its
body. When it passes, the client cancels the exchange. With fail-open on (the
default), an outage returns an allow with `failedOpen()` true.
`failOpen(false)` throws the error instead.

```java
try {
    CheckResult verdict = client.check(event);
} catch (ServerException e) {
    // e.statusCode(), e.code(), e.serverMessage(), e.requestId(), e.details(), e.hint()
    throw new IllegalStateException("signalgate refused the check: " + e.getMessage(), e);
}
```

A 401, a 404 and a refused redirect carry the hint
*"is base_url your SignalGate Open Source server?"* in `e.hint()`, and
`e.getMessage()` ends with it. `e.details()` lists the fields a 400 names
(`[Detail[field=ip, issue=invalid, message=...]]`).

The exceptions are unchecked, all under the sealed `ClientException`:
`ConfigException` (bad configuration, an event that cannot be sent, or a
closed client), `CheckTimeoutException`, `NetworkException` and
`ServerException`, whose subclass `MalformedResponseException` (code
`MALFORMED_RESPONSE`) is a malformed 2xx. `CheckTimeoutException` is not
`java.util.concurrent.TimeoutException`. `errorType()` gives the error's type
name, as the DEBUG line's `error_type` shows it (`ConfigError`,
`TimeoutError`, `NetworkError`, `ServerError`, `MalformedResponse`, the same
in every client).

When the thread that called `check` is interrupted, the attempt is cancelled
and `check` throws a `NetworkException` at once with the thread's interrupt
status kept, never a failed-open allow: the caller stopped waiting, the server
did not fail.

## The log queue

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under `log` and `close`.

`log` never blocks and never throws. One daemon thread, `signalgate-oss-log`,
started by the first event accepted, delivers the queue.

`close(Duration deadline)` (and `close()`, with five times the log timeout,
for try-with-resources) closes the client. After `close`, `check` throws a
`ConfigException`.

## Configuration

`Client.builder(baseUrl, apiKey)`, its options, then `build()` (or
`Client.create(baseUrl, apiKey)` for the defaults). `baseUrl` must be an
absolute `http` or `https` URL with a host and without user info, query or
fragment; a path prefix is kept (for a server behind a reverse proxy at a
sub-path) and trailing slashes are stripped. A `baseUrl` that holds an `@`
anywhere is refused, since a password whose `/`, `?` or `#` is not escaped
ends the host early and would leave the user name as the host; write an `@`
of a path as `%40`. A host name with a `:` outside the brackets of an IPv6
address, a port above 65535, a space, a control character, a backslash and any
character outside ASCII are refused too, and so is a host name `java.net.URI` cannot
read as one (a name with a `_`, for example: the JDK's HTTP client cannot
call it), and so is a path holding a character `java.net.URI` refuses (`[`,
`]`, `{`, `}`, `|`, `^`, `"`, `<`, `>`, `` ` `` or a `%` not followed by two
hex digits): percent-encode it. `apiKey` must be non-empty visible ASCII. No error message repeats the
URL, any part of it (the scheme included) or the key.

```java
Client client = Client.builder("http://localhost:8080", apiKey)
        .checkTimeoutMs(3000)
        .logTimeoutMs(1000)
        .logQueueCapacity(10000)
        .logMaxRetries(3)
        .logRetryBaseMs(200)
        .failOpen(true)
        .build();
```

| Option | Default | Meaning |
|---|---|---|
| `checkTimeoutMs` | `3000` | the deadline of one check, the answer's body included (at least 1) |
| `logTimeoutMs` | `1000` | the deadline of each log attempt, the answer's body included (at least 1) |
| `logQueueCapacity` | `10000` | the bounded log queue (at least 1) |
| `logMaxRetries` | `3` | retries after the first attempt (so 4 attempts; at least 0) |
| `logRetryBaseMs` | `200` | the backoff base (200, 400, 800 ms; at most 60 s a wait) |
| `failOpen` | `true` | on an outage `check` returns an allow marked `failedOpen()` |
| `transport` | `HttpTransport` | inject a `Transport` (tests); the client never closes it |
| `logger` | `System.getLogger("ai.signalgate.oss")` | the `System.Logger` the client writes to |

The client reads at most 64 KiB of an answer (`Constants.MAX_ANSWER_BYTES`): a
longer 2xx is malformed and fails open, a longer 5xx fails open on `check` and
is retried on `log` like any 5xx, and a longer 4xx gives a `ServerException`
with an empty code. A 3xx of any length is a `ServerException` with the code
`REDIRECT_REFUSED`. It asks for `Accept-Encoding: identity` and inflates
nothing, keeps no cookie, and speaks HTTP/1.1.

### Proxies, TLS and the network

The JDK's HTTP client reads no proxy variable itself; this client reads
`HTTPS_PROXY` (for https URLs) and `HTTP_PROXY` (for http ones), the
upper-case name before the lower-case one, with the exceptions of `NO_PROXY`
(host names with their subdomains, `.domain` for the subdomains alone, IP
addresses, CIDR ranges, each with an optional `:port`, or `*`), as Go's
net/http reads them, when the client is built. `localhost` and loopback
addresses are never proxied. In a CGI process (`REQUEST_METHOD` set) the
client ignores `HTTP_PROXY` and `http_proxy` and calls an http server
directly.

The client can use only an `http://host[:port]` proxy without user info: it
sends no proxy credential and speaks to a proxy in plain HTTP, with no TLS
or SOCKS. The Go client can use such proxies, and the Python client an
`https://` proxy and one with user info (a `socks5://` one needs PySocks,
which it does not install); this one refuses them, and only where they
apply. When the proxy your server's calls would go through has user info,
is an `https://` or `socks5://` URL, has a port above 65535, has a host name
`java.net.URI` cannot read (a name with a `_`, which Go and Python use) or
is not a URL, `build()` throws a `ConfigException` that names the variable
and never prints its value; name the server in `NO_PROXY` or use a plain
proxy. A variable that does not apply to your server (the other
scheme's, or any with a loopback server or a `NO_PROXY` match) never stops
the client. With no proxy variable set, the JVM's own proxy settings
(`http.proxyHost` and the other system properties) apply. With
`java.net.useSystemProxies=true` and no proxy property for the scheme, the
JVM's proxy selector asks the system on every request. The client asks it on
one of the HTTP client's threads, inside the attempt's deadline: a slow
answer ends a check at its deadline, as a timeout, and holds that thread
until it comes. Those threads have no cap, so their number grows with the
rate of attempts (checks and logs) times the lookup's length.

TLS is the JDK's own, with its trust store, loaded when the client is built
so the first call's deadline does not pay for it; there is no option to
change or skip verification.

The JDK's HTTP client tries only the first address a name resolves to, in the
order the JVM gives (`java.net.preferIPv6Addresses`), and races no address
family: a dual-stack name whose first address drops packets times out (and
fails open) rather than falling back to the other family, and one whose first
address refuses the connection fails at once. Use a name, or an address,
that the server answers on first. A resolver that does not answer holds the
call no longer than its deadline, but the lookup goes on in one of the HTTP
client's threads until the system resolver gives up. On Windows the JDK
reports a refused connect at once: 4 to 5 ms per connect with JDK 17 and 25
on Windows Server 2025, where the system's own blocking connect fails only
after it has retried the SYN, 2.03 s later.

## Logging

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Logging.

The client writes to a `java.lang.System.Logger`: the one given to `logger`,
else `System.getLogger("ai.signalgate.oss")`, which goes to
`java.util.logging` (INFO and above to standard error by default) unless a
bridge to another logging library is installed. Each line is
`signalgate-oss: <message> key=value …`, and a WARN line is logged at
`Level.WARNING`.

To silence the client, pass `.logger(DiscardLogger.INSTANCE)`. No `toString`
of the client, its builder or its transport shows the API key.

## Metrics

The counters, with their labels and when each is counted, are in the
integration guide's [Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Counters.

```java
Metrics m = client.metrics();
m.get("check_failed_open_total");
m.get("log_dropped_total", Map.of("reason", "queue_full"));
Map<String, Long> snapshot = m.snapshot(); // every counter, e.g. log_dropped_total{reason="closed"}
```

## User-Agent

The headers every client sends are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Headers.
Every request carries `User-Agent: signalgate-oss-java/<version> (java/<java.version>; <os>)`.

## Tests

The Java client's row of CONTRIBUTING's [Build and test](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/CONTRIBUTING.md#build-and-test) says what to install and how to run its tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
