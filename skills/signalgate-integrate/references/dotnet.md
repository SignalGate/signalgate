# .NET

The .NET client of SignalGate Open Source, for Step 4 of
[SKILL.md](../SKILL.md), whose rules this sketch follows. The reference is
the client's
[README](https://github.com/SignalGate/signalgate/blob/main/clients/dotnet/README.md).

## Install

The package id, the assembly and the namespace are `SignalGate.Oss`. It
targets .NET 10 and has no package dependency.

- After the first release: `dotnet add package SignalGate.Oss`, from
  nuget.org.
- Before it, the package is on no registry: reference the project of a
  checkout of the repository.

  ```xml
  <ItemGroup>
    <ProjectReference Include="path/to/signalgate/clients/dotnet/src/SignalGate.Oss/SignalGate.Oss.csproj" />
  </ItemGroup>
  ```

## The gate

```csharp
using SignalGate.Oss;

// Program.cs: one client. Registered with a factory, the container disposes
// it at shutdown, which delivers the queued log events.
builder.Services.AddSingleton(sp => new Client(
    Environment.GetEnvironmentVariable("SIGNALGATE_OSS_URL")!,
    Environment.GetEnvironmentVariable("SIGNALGATE_OSS_API_KEY")!));

// The gate. In ASP.NET Core, pass HttpContext.RequestAborted as the token.
static async Task<bool> SignupAsync(Client sg, string email, string clientIp,
    string? envelope, string? doneEnvelope, CancellationToken cancellationToken)
{
    // A ServerException (a bad API key, base URL or event) propagates: never an allow.
    CheckResult verdict = await sg.CheckAsync(new Event(email, clientIp, "signup") { Envelope = envelope }, cancellationToken);
    // write verdict.CheckId, Action and FailedOpen to the app's log
    if (verdict.IsBlock)
    {
        return false; // the app's own refusal
    }
    CreateAccount(email);
    sg.Log(new Event(email, clientIp, "signup") { Envelope = doneEnvelope });
    return true;
}
```

`new Event(userId, ip, method)` takes `Timestamp`, `Envelope` and `Custom` by
initializer; a null or empty envelope is left out. `CheckResult` has
`CheckId`, `Action`, `EnvelopeError`, `FailedOpen` and `IsBlock`.

## The target

```csharp
sg.Log(new Event(phone, clientIp, "otp_verified") { Envelope = envelope });
```

## Notes

- An instance passed to `AddSingleton` directly is not disposed by the
  container. Outside a container, use `await using` or call `CloseAsync` at
  shutdown; a client that is never closed drops what it had queued.
- A cancelled token makes `CheckAsync` throw `OperationCanceledException`,
  never a failed-open allow: the caller stopped waiting.
