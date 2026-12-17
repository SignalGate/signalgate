# SignalGate Open Source — .NET client

[![.NET 10](https://img.shields.io/badge/.NET-10-blue.svg)](https://dotnet.microsoft.com/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Thin HTTP client for a SignalGate Open Source server. Embed it in your backend
to call the data plane of the server you run: `POST /v1/check` (a verdict you
gate on) and `POST /v1/log` (asynchronous telemetry). The client does **no
crypto**: the envelope is the opaque `sgo1.…` string the browser collector
(`collector/browser` in this repository, `@signalgate/oss-browser`) produces,
and the client forwards it verbatim.

The client calls only the base URL you pass to its constructor. There is no
default host, the library reads no SignalGate environment variable, and it
follows no redirect, so the API key is never sent anywhere else.

The [integration guide](../../docs/integration.md) covers the two calls,
verdicts and fail-open, the browser collector and all six clients;
[troubleshooting](../../docs/troubleshooting.md) maps each error to its fix.

## Install

The package id, the assembly and the namespace are `SignalGate.Oss`. Its
version is the SignalGate Open Source release version
(`Constants.SdkVersion`). Add it from nuget.org:

```bash
dotnet add package SignalGate.Oss
```

It targets .NET 10 (`net10.0`) and has no package dependency: HTTP is the
runtime's `SocketsHttpHandler`, the JSON writer is the client's own and the
answers are read with `System.Text.Json`. It is not strong-named.

Until the first release the version is `0.0.0` and the package is on no
registry: reference the project from a checkout of this repository:

```xml
<ItemGroup>
  <ProjectReference Include="path/to/signalgate/clients/dotnet/src/SignalGate.Oss/SignalGate.Oss.csproj" />
</ItemGroup>
```

## Quickstart

`CheckAsync` and `Log` are **two calls at two points in your funnel**, not two
ways to send one event:

- **`CheckAsync` — before the action you are gating.** Returns a verdict you
  act on. The server records the check.
- **`Log` — after the action completes.** Fire-and-forget telemetry; no
  verdict. These are the events the worker mines rules from.

A complete example (the repository's tests compile it and run its gate against
a stub server):

```csharp
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using SignalGate.Oss;

namespace MyApp;

public sealed class SignupGate
{
    private readonly Client _client;

    public SignupGate(Client client) => _client = client;

    // Gates one signup. clientIp comes from your framework's trusted-proxy
    // setting; envelope is the collector's sgo1 string for this step (null if
    // it could not run), doneEnvelope the one it made for the completed step.
    public async Task<bool> SignupAsync(string email, string clientIp, string? envelope, string? doneEnvelope,
        CancellationToken cancellationToken = default)
    {
        Event signup = new(email, clientIp, "signup")
        {
            Envelope = envelope,
            Custom = new Dictionary<string, object?> { ["plan"] = "free" },
        };

        // 1. Before the gated action: get a verdict and act on it. A
        // ServerException is a broken integration (a bad API key, a base URL
        // that is not your server, a bad event): let it surface, do not treat
        // it as an allow.
        CheckResult verdict = await _client.CheckAsync(signup, cancellationToken);
        if (verdict.IsBlock)
        {
            return false;
        }

        CreateTheAccount(email); // your protected action

        // 2. After the action completes: log it, with its own envelope. The
        // success event, signup_verified, is logged by the later step that
        // confirms the account.
        _client.Log(new Event(email, clientIp, "signup") { Envelope = doneEnvelope });
        return true;
    }

    private static void CreateTheAccount(string email)
    {
        // ...
    }

    // At startup: one client for the process, shared by every request.
    public static async Task RunAsync()
    {
        await using Client client = new(
            Environment.GetEnvironmentVariable("SIGNALGATE_OSS_URL")!,       // e.g. http://localhost:8080
            Environment.GetEnvironmentVariable("SIGNALGATE_OSS_API_KEY")!);  // an sgk_ key issued by your server
        SignupGate gate = new(client);
        // Start your HTTP server here and route each signup to
        // gate.SignupAsync(...); this method returns at your shutdown.
        Console.WriteLine("ready: " + gate);
    } // disposing the client drains the log queue
}
```

The example reads the server URL and API key from environment variables in
application code; the library itself never does. You can call `Log` on its
own for actions you are not gating. Build one client, share it (in ASP.NET
Core, register it as a singleton with a factory,
`AddSingleton(sp => new Client(…))`, so the container disposes it at
shutdown; an instance you pass to `AddSingleton` is not disposed by the
container), and dispose or close it at shutdown: no exit hook does it for
you, and a client that is never closed does not hold the process, but drops
what it had queued.

> **One envelope per call.** The server's replay guard accepts an envelope
> once: a second check with the same envelope gets `envelope_error`
> `REQUEST_REJECTED`, and a second log is answered 202 but not stored. Give
> each call an envelope the collector made for it.

## The event

The rules every client shares are in the integration guide's
[The event](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#the-event) and, for the envelope's size,
[Passing the envelope through](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#passing-the-envelope-through).

`new Event(userId, ip, method)` with the optional `Timestamp`, `Envelope` and
`Custom` set by initializer.

| Member | Type | Rule |
|---|---|---|
| `UserId` | `string` | required |
| `Ip` | `string` | required |
| `Method` | `string` | required |
| `Timestamp` | `DateTimeOffset`, `DateTime` or `string` | optional; null is now |
| `Envelope` | `string` | optional; null or empty is left out |
| `Custom` | `IReadOnlyDictionary<string, object?>` | optional; null is left out, an empty one is sent as `{}` |

A `DateTime` must say its zone: one of kind `Utc` or `Local` is converted to
UTC, and one of kind `Unspecified` (what `DateTime.Parse` gives for text
without an offset) is refused, since it could be any instant.

The values of `Custom` are
`null`, `string`, `bool`, the integer types (`int`, `long`, `ulong`,
`Int128`, `BigInteger` and the others), `decimal`, a finite `double` or
`float`, a `JsonElement`, a list (an array or any `IList`) or a dictionary
with string keys. Integers keep every digit, and a `double` or `float` is
written with the shortest digits that read back as the same value (`0.1`,
never a widened `0.10000000149011612`), whatever the culture. A missing
`UserId`, `Ip` or `Method`, text that is not valid Unicode (a lone surrogate),
or a `Custom` value JSON cannot hold (a `HashSet`, a `byte[]`, a `char`, an
enum, `NaN`, a dictionary that holds itself) makes `CheckAsync` throw a
`ConfigException` without a request, and `Log` drop the event. The message
names the member or the type, never the value.

The client measures the envelope as the body carries it: the JSON string's
content as the client writes it, escapes included (a NUL is six bytes, U+2028
three).

## The verdict

The rules every client shares are in the integration guide's
[Verdicts](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#verdicts).

`CheckAsync` returns a `CheckResult`:

| Property | Meaning |
|---|---|
| `CheckId` | the server's UUIDv7 id of the check (for the admin plane's explain route); null when the client failed open |
| `Action` | `allow`, `dry_run_block` or `block` (or an action of a later server) |
| `IsBlock` | true for `block` alone |
| `EnvelopeError` | the server's code for an envelope it could not use, else null |
| `ProcessingTimeUs` | the server's processing time, or null |
| `RequestId` | the answer's `X-Request-Id`, or null |
| `FailedOpen` | the client made this allow up because the server gave no verdict |

The constants are `Constants.ActionAllow`, `ActionDryRunBlock` and
`ActionBlock`.

## Fail-open and errors

The rules every client shares are in the integration guide's
[Errors and fail-open](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#errors-and-fail-open) and, for the check's one attempt,
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour).

`CheckAsync` makes at most one attempt, never retried, within 3000 ms of the
call: encoding the event counts against that one deadline, which covers
resolving the host name, connecting (a TLS handshake and a proxy tunnel
included), waiting for the answer and reading its body. The code that ends an
attempt at its deadline and fails open (or throws, with `FailOpen = false`) is
loaded and compiled the first time it runs, after the deadline has passed, so
the first check of a process to time out, whichever check that is, can end
past its deadline, and further past it on a slow host. With fail-open on (the
default), an outage returns an allow with `FailedOpen` true.
`FailOpen = false` throws the error instead.

```csharp
try
{
    CheckResult verdict = await client.CheckAsync(ev, cancellationToken);
}
catch (ServerException e)
{
    // e.StatusCode, e.Code, e.ServerMessage, e.RequestId, e.Details, e.Hint
    throw new InvalidOperationException("the SignalGate server refused the check: " + e.Message, e);
}
```

A 401, a 404 and a refused redirect carry the hint
*"is base_url your SignalGate Open Source server?"* in `e.Hint`, and
`e.Message` ends with it. `e.Details` lists the fields a 400 names
(`Detail { Field = ip, Issue = invalid, Message = … }`).

The exceptions all derive from `ClientException`, a closed set:
`ConfigException` (bad configuration, an event that cannot be sent, or a
closed client), `CheckTimeoutException`, `NetworkException` and
`ServerException`, whose subclass `MalformedResponseException` (code
`MALFORMED_RESPONSE`) is a malformed 2xx. `CheckTimeoutException` is not
`System.TimeoutException`; it is any attempt its deadline ended, wherever the
attempt was (not yet started, the name's lookup, the connect, TLS, the headers
or the body),
and `NetworkException` one that failed before its deadline. `ErrorType` gives
the error's type name, as the DEBUG line's `error_type` shows it
(`ConfigError`, `TimeoutError`, `NetworkError`, `ServerError`,
`MalformedResponse`, the same in every client).

The `CancellationToken` of `CheckAsync` is your own end of the wait (in ASP.NET
Core, `HttpContext.RequestAborted`): when it is cancelled the attempt ends at
once and `CheckAsync` throws an `OperationCanceledException`, never a
failed-open allow, since the caller stopped waiting and the server did not
fail.

## The log queue

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under `log` and `close`.

`Log` never blocks and never throws. One background thread,
`signalgate-oss-log`, started by the first event accepted, delivers the queue.

`CloseAsync(deadline, cancellationToken)` (and `Close`, `Dispose` and
`DisposeAsync`, which take five times the log timeout) keeps delivering the
queue until it is empty, the deadline passes or the token is cancelled (a
cancelled token ends the drain early; the task still completes). Every call returns the first call's task. A
deadline over `int.MaxValue` ms (about 24.8 days), given or five times the log
timeout, is cut to it. After it, `CheckAsync` throws a `ConfigException`.

## Configuration

`new Client(baseUrl, apiKey)` takes the defaults, and
`new Client(baseUrl, apiKey, new ClientOptions { … })` sets options.
`baseUrl` must be an absolute `http` or `https` URL with a host and without
user info, query or fragment; a path prefix is kept, as written (for a server
behind a reverse proxy at a sub-path), and trailing slashes are stripped. A
`baseUrl` that holds an `@` anywhere is refused, since a password whose `/`,
`?` or `#` is not escaped ends the host early and would leave the user name as
the host; write an `@` of a path as `%40`. A host name with a `:` outside the
brackets of an IPv6 address, a port above 65535, a space, a control character,
a backslash and any character outside ASCII are refused too. `apiKey` must
be non-empty visible ASCII. No error message repeats the URL, any part of it
(the scheme included) or the key.

```csharp
Client client = new("http://localhost:8080", apiKey, new ClientOptions
{
    CheckTimeoutMs = 3000,
    LogTimeoutMs = 1000,
    LogQueueCapacity = 10000,
    LogMaxRetries = 3,
    LogRetryBaseMs = 200,
    FailOpen = true,
});
```

| Option | Default | Meaning |
|---|---|---|
| `CheckTimeoutMs` | `3000` | the deadline of one check, the answer's body included (at least 1) |
| `LogTimeoutMs` | `1000` | the deadline of each log attempt, the answer's body included (at least 1) |
| `LogQueueCapacity` | `10000` | the bounded log queue (at least 1) |
| `LogMaxRetries` | `3` | retries after the first attempt (so 4 attempts; at least 0) |
| `LogRetryBaseMs` | `200` | the backoff base (200, 400, 800 ms; at most 60 s a wait) |
| `FailOpen` | `true` | on an outage `CheckAsync` returns an allow marked `FailedOpen` |
| `Transport` | `HttpTransport` | inject an `ITransport` (tests); the client never disposes it |
| `Logger` | a `ConsoleLogger` | the `IClientLogger` the client writes to |

The client reads at most 64 KiB of an answer (`Constants.MaxAnswerBytes`): a
longer 2xx is malformed and fails open, a longer 5xx fails open on
`CheckAsync` and is retried on `Log` like any 5xx, and a longer 4xx gives a
`ServerException` with an empty code. A 3xx of any length is a
`ServerException` with the code `REDIRECT_REFUSED`. It asks for
`Accept-Encoding: identity` and inflates nothing, keeps no cookie, sends no
trace header, and speaks HTTP/1.1.

### Proxies, TLS and the network

The client uses the runtime's default proxy, `HttpClient.DefaultProxy`, which
.NET reads once per process: `HTTPS_PROXY` for https URLs and `HTTP_PROXY`
for http ones (in either case), else `ALL_PROXY`, with the exceptions of
`NO_PROXY`; with none of them set, the system's proxy settings on Windows and
macOS. A proxy URL's user info is sent to the proxy. A loopback server
(`localhost`, `127.0.0.1`, `[::1]`) is never called through a proxy, and
neither is an http server in a CGI process (`REQUEST_METHOD` set), where a
request's `Proxy` header becomes `HTTP_PROXY`.

The system's proxy lookup runs before the attempt's deadline can cut it:
the runtime asks the proxy synchronously, with no token. On Windows that is
WinINet's "Automatically detect settings" (WPAD, Windows' default) or a PAC
script through WinHTTP, and on macOS a PAC URL. The Java client asks the
system too, only with `java.net.useSystemProxies=true` and inside the
attempt's deadline; the Go, Node, PHP and Python clients run no such
lookup. A slow lookup ends a check at the client's backstop, its timeout
plus 100 ms, as a `TimeoutError` (failed open, or a `CheckTimeoutException`
with `FailOpen` off), and holds a pool thread for its length. The backstop
itself needs a free pool thread, so concurrent checks behind a slow lookup
can hold every thread the pool has and delay it until the pool adds one
(half a second and more with one processor); `ThreadPool.SetMinThreads`
above the number of such checks keeps it at its 100 ms. The runtime keeps a
failed auto-detection for 2 minutes per process. Only the first proxy of a
PAC script's list is used. Setting `HTTPS_PROXY` or `HTTP_PROXY` (with
`NO_PROXY` for the servers to reach directly), or turning automatic
detection off, avoids the lookup.

TLS is the runtime's own (SChannel on Windows, OpenSSL on Linux, the system's
on macOS), with the system's trust store; there is no option to change or
skip verification. On Linux the first https call loads OpenSSL inside its own
deadline.

A name whose addresses span both families is connected to as Go's dialer
does: the addresses of the first address's family are tried in turn, each
with a share of the time left, and the other family starts 300 ms after the
first connect began, or at once when the first family has failed, so a name
whose IPv6 path drops packets is reached over IPv4. The name's lookup is
bounded by the deadline, but it goes on in the runtime's resolver until the
system gives up on it. On Windows a refused connect fails only after the
system has retried the SYN, about 2 s later. So on Windows, where
`localhost` resolves to `::1` first, `http://localhost:<port>` to a server
listening on `127.0.0.1` alone (the server's default address) waits the
300 ms fallback on every new connection, and a check timeout under about
300 ms then fails open: name such a server `http://127.0.0.1:<port>`.

Connections are reused, and retired after 30 s of idleness, before the
server's own 60 s idle timeout closes them. A request is never sent twice: a
check that meets a connection the server closed at that moment fails open as
a `NetworkError` (the server never saw it) rather than being resent. A new
connection that is not ready 25 ms after the longest timeout of the client
(lookup, TCP, TLS and a proxy tunnel; its lookup and TCP connect also 25 ms
after the deadline of the call that asked for it) is abandoned, even when no
call waits for it any more. The 25 ms let the call's own deadline pass first.

## Logging

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Logging.

The client writes to an `IClientLogger`: the one given to `Logger`, else a
`ConsoleLogger`, which writes `<LEVEL> <message> key=value …` to standard
error (`Console.Error`), DEBUG off (`new ConsoleLogger(debug: true)` turns it
on). Each message starts with `signalgate-oss: `.

To silence the client, pass
`Logger = DiscardLogger.Instance`. No `ToString` of the client, its options or
its transport shows the API key, and the debugger does not show the field
that holds it.

To write to `Microsoft.Extensions.Logging`, an adapter of a few lines
(the package is yours to reference; this client depends on none):

```csharp
using Microsoft.Extensions.Logging;
using SignalGate.Oss;

public sealed class ClientLogAdapter(ILogger<Client> inner) : IClientLogger
{
    public void Debug(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) =>
        inner.LogDebug("{Line}", ConsoleLogger.FormatLine(message, fields));

    public void Info(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) =>
        inner.LogInformation("{Line}", ConsoleLogger.FormatLine(message, fields));

    public void Warn(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) =>
        inner.LogWarning("{Line}", ConsoleLogger.FormatLine(message, fields));

    public void Error(string message, IReadOnlyList<KeyValuePair<string, object?>> fields) =>
        inner.LogError("{Line}", ConsoleLogger.FormatLine(message, fields));
}
```

## Metrics

The counters, with their labels and when each is counted, are in the
integration guide's [Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Counters.

```csharp
Metrics m = client.Metrics();
m.Get("check_failed_open_total");
m.Get("log_dropped_total", new Dictionary<string, string> { ["reason"] = "queue_full" });
IReadOnlyDictionary<string, long> snapshot = m.Snapshot(); // every counter, e.g. log_dropped_total{reason="closed"}
```

## User-Agent

The headers every client sends are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Headers.
Every request carries `User-Agent: signalgate-oss-dotnet/<version> (dotnet/<runtime version>; <os>)`.

## Tests

The .NET client's row of CONTRIBUTING's [Build and test](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/CONTRIBUTING.md#build-and-test) says what to install and how to run its tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
