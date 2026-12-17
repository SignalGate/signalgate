using System;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using MyApp;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>
/// The README's complete check-and-log example is this suite's
/// Readme/SignupGate.cs, compiled with the suite (every warning an error), and
/// its gate is run against a stub: a block refuses the signup, an allow lets
/// it through and logs the completed step.
/// </summary>
public sealed class ReadmeTest
{
    private static string Example()
    {
        string readme = File.ReadAllText(Path.Combine(Fixtures.RepoRoot(), "clients", "dotnet", "README.md")).ReplaceLineEndings("\n");
        foreach (Match m in Regex.Matches(readme, "```csharp\n(.*?)```", RegexOptions.Singleline))
        {
            if (m.Groups[1].Value.Contains("public sealed class SignupGate", StringComparison.Ordinal))
            {
                return m.Groups[1].Value;
            }
        }
        throw new FixtureException("README.md has no complete example (a csharp block with the class SignupGate)");
    }

    [Fact]
    public async Task TheCompleteExampleCompilesAndRuns()
    {
        string src = Example();
        string compiled = File.ReadAllText(Path.Combine(Fixtures.RepoRoot(), "clients", "dotnet", "tests", "SignalGate.Oss.Tests", "Readme", "SignupGate.cs"))
            .ReplaceLineEndings("\n");
        Assert.Equal(compiled, src);
        Assert.DoesNotContain("RemoteIpAddress", src, StringComparison.Ordinal);
        Assert.DoesNotContain("Connection.Remote", src, StringComparison.Ordinal);
        foreach (string action in new[] { "block", "allow" })
        {
            using Stub s = new((r, n) => r.Path.EndsWith("/check", StringComparison.Ordinal) ? Stub.Verdict(r, action) : Stub.Accepted(r));
            await using Client client = new(s.Url, Fixtures.TestApiKey, new ClientOptions { Logger = new CaptureLogger() });
            bool allowed = await new SignupGate(client).SignupAsync("user@example.com", "203.0.113.7", "sgo1.a", "sgo1.b");
            Assert.Equal(action == "allow", allowed);
            if (allowed)
            {
                Assert.True(Fixtures.WaitFor(TimeSpan.FromSeconds(5), () => s.Count == 2));
                Assert.Equal("/v1/log", s.Requests()[1].Path);
                Assert.Contains("\"envelope\":\"sgo1.b\"", s.Requests()[1].Text, StringComparison.Ordinal);
                Assert.Contains("\"method\":\"signup\"", s.Requests()[1].Text, StringComparison.Ordinal);
            }
            else
            {
                Assert.Equal(1, s.Count);
            }
            Assert.Contains("\"custom\":{\"plan\":\"free\"}", s.Requests()[0].Text, StringComparison.Ordinal);
        }
    }
}
