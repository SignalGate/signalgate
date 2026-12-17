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
