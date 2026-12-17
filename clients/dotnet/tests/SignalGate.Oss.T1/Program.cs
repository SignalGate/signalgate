using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using SignalGate.Oss.Tests;
using static SignalGate.Oss.Tests.Fixtures;

namespace SignalGate.Oss.T1;

/// <summary>
/// The T1 runner of this client: every scenario of t1-scenarios.v1.json
/// against a real signalgate serve. The repository's T1 harness (the Go test
/// TestClients_T1, run by make test-clients-t1) boots the server, makes the
/// scenarios' setup, key and rule, resolves each scenario for this client
/// (the server's base URL, the API keys, freshly sealed envelopes, the
/// user_id t1-dotnet-&lt;scenario&gt;) into a file, builds this program and runs
/// it with SIGNALGATE_T1_SCENARIOS naming that file; afterwards it checks the
/// rows the server stored. The expectations are read here, from the fixture
/// in place. Run without the harness's files, it fails rather than skips.
/// </summary>
internal static class Program
{
    private const string ScenariosVar = "SIGNALGATE_T1_SCENARIOS";

    /// <summary>
    /// The file this runner appends the name of each completed scenario to
    /// (one per line, once every check of the scenario passed); the harness
    /// requires every scenario of the fixture there, in its order.
    /// </summary>
    private const string ResultsVar = "SIGNALGATE_T1_RESULTS";

    private static async Task<int> Main()
    {
        try
        {
            return await RunAsync().ConfigureAwait(false);
        }
        catch (FixtureException e)
        {
            await Console.Error.WriteLineAsync("T1 FAIL: " + e.Message).ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> RunAsync()
    {
        string? path = Environment.GetEnvironmentVariable(ScenariosVar);
        if (string.IsNullOrEmpty(path))
        {
            throw new FixtureException(ScenariosVar + " is not set: this runner is started by the T1 harness (make test-clients-t1), "
                + "which boots a real signalgate serve and resolves the scenarios for it");
        }
        string? results = Environment.GetEnvironmentVariable(ResultsVar);
        if (string.IsNullOrEmpty(results))
        {
            throw new FixtureException(ResultsVar + " is not set: the T1 harness names the file of completed scenarios");
        }
        JsonElement f = Members(Load(path), path, ["contract", "version", "lang", "scenarios"], []);
        if (Str(f, "contract") != "client-t1-resolved" || Int32Of(Get(f, "version")) != 1 || Str(f, "lang") != "dotnet")
        {
            throw new FixtureException(path + ": " + Str(f, "contract") + " " + Get(f, "version") + " for " + Str(f, "lang"));
        }
        List<JsonElement> fixture = [.. List(Get(LoadT1(), "scenarios"))];
        List<JsonElement> resolved = [];
        int i = 0;
        foreach (JsonElement o in List(Get(f, "scenarios")))
        {
            resolved.Add(Members(o, "scenarios[" + i++ + "]", ["name", "base_url", "api_key", "event"], []));
        }
        List<string> want = [.. fixture.Select(s => Str(s, "name")!)];
        List<string> got = [.. resolved.Select(s => Str(s, "name")!)];
        if (!want.SequenceEqual(got))
        {
            throw new FixtureException("the resolved scenarios [" + string.Join(", ", got) + "] are not the fixture's [" + string.Join(", ", want) + "]");
        }
        int failed = 0;
        for (int k = 0; k < fixture.Count; k++)
        {
            List<string> errs = await ScenarioAsync(fixture[k], resolved[k]).ConfigureAwait(false);
            string name = want[k];
            if (errs.Count > 0)
            {
                failed++;
                await Console.Error.WriteLineAsync("--- FAIL " + name + ":\n" + string.Join("\n", errs)).ConfigureAwait(false);
                continue;
            }
            await File.AppendAllTextAsync(results, name + "\n", new UTF8Encoding(false)).ConfigureAwait(false);
            Console.WriteLine("--- PASS " + name);
        }
        if (failed > 0)
        {
            Console.WriteLine("T1 FAIL: " + failed + " of " + fixture.Count + " scenarios");
            return 1;
        }
        Console.WriteLine("T1 PASS: " + fixture.Count + " scenarios");
        return 0;
    }

    /// <summary>
    /// The scenario's calls on a fresh client with the default options, closed
    /// with a 2 s deadline at once (so a log is delivered by close's drain, not
    /// by a wait before it), then each outcome, the WARN lines and the
    /// counters after close compared with what the fixture's expectation
    /// gives for all the calls: a log expected sent counts no drop (every
    /// queued event has ended by then), and the harness checks what the
    /// server stored.
    /// </summary>
    private static async Task<List<string>> ScenarioAsync(JsonElement sc, JsonElement r)
    {
        List<string> errs = [];
        Event ev = FixtureEvent(Get(r, "event"), DateTimeOffset.UtcNow, s => s, false);
        foreach (string text in new[] { ev.UserId, ev.Envelope ?? "" })
        {
            if (text.StartsWith('$') || text.Contains("$lang", StringComparison.Ordinal))
            {
                errs.Add("the harness left the directive " + text + " unresolved");
            }
        }
        if (!ev.UserId.StartsWith("t1-dotnet-", StringComparison.Ordinal))
        {
            errs.Add("user_id " + ev.UserId + " is not this client's");
        }
        int calls = IsNull(Get(sc, "calls")) ? 1 : Int32Of(Get(sc, "calls"));
        JsonElement exp = Get(sc, "expect");
        CaptureLogger logs = new();
        Client client = new(Str(r, "base_url")!, Str(r, "api_key")!, new ClientOptions { Logger = logs });
        int first = -1;
        try
        {
            for (int i = 0; i < calls; i++)
            {
                switch (Str(sc, "call"))
                {
                    case "check":
                        CheckResult? res = null;
                        Exception? err = null;
                        try
                        {
                            res = await client.CheckAsync(ev).ConfigureAwait(false);
                        }
                        catch (ServerException e)
                        {
                            err = e;
                        }
                        errs.AddRange(CheckOutcome(exp, res, err).Select(e => "call " + (i + 1) + ": " + e));
                        break;
                    case "log":
                        client.Log(ev);
                        break;
                    default:
                        throw new FixtureException("call " + Str(sc, "call"));
                }
                if (first < 0)
                {
                    first = logs.Count("WARN");
                }
            }
        }
        finally
        {
            await client.CloseAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        errs.AddRange(CounterOutcome(exp, Str(sc, "call")!, client.Metrics(), calls).Select(e => "after close(2 s): " + e));
        int last = logs.Count("WARN");
        if (Str(sc, "call") == "log")
        {
            first = last;
        }
        errs.AddRange(WarnOutcome(exp, first, last));
        if (errs.Count > 0)
        {
            errs.Add(logs.Dump());
        }
        return errs;
    }
}
