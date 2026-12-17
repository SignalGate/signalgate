using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace SignalGate.Oss.Tests;

/// <summary>Runs the tests' child process (SignalGate.Oss.Child) with the runtime that runs the tests.</summary>
public static class Child
{
    /// <summary>The dotnet host of this runtime: the shared framework lives in &lt;root&gt;/shared/Microsoft.NETCore.App/&lt;version&gt;.</summary>
    public static string DotnetHost()
    {
        string framework = RuntimeEnvironment.GetRuntimeDirectory();
        DirectoryInfo root = new DirectoryInfo(framework.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)).Parent!.Parent!.Parent!;
        string host = Path.Combine(root.FullName, OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        if (!File.Exists(host))
        {
            throw new FixtureException("no dotnet host at " + host);
        }
        return host;
    }

    /// <summary>
    /// Runs the child with <paramref name="args"/>, its environment this
    /// process's with every proxy variable and REQUEST_METHOD removed and then
    /// <paramref name="env"/> applied (a null value removes the variable).
    /// </summary>
    public static (int Code, string Output, string Error) Run(string[] args, IReadOnlyDictionary<string, string?>? env, TimeSpan timeout)
    {
        ProcessStartInfo psi = new(DotnetHost())
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "SignalGate.Oss.Child.dll"));
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        foreach (string k in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy", "REQUEST_METHOD" })
        {
            _ = psi.Environment.Remove(k);
        }
        if (env is not null)
        {
            foreach ((string k, string? v) in env)
            {
                if (v is null)
                {
                    _ = psi.Environment.Remove(k);
                }
                else
                {
                    psi.Environment[k] = v;
                }
            }
        }
        using Process p = Process.Start(psi)!;
        System.Threading.Tasks.Task<string> output = p.StandardOutput.ReadToEndAsync();
        System.Threading.Tasks.Task<string> error = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeout))
        {
            p.Kill(entireProcessTree: true);
            throw new FixtureException("the child did not end within " + timeout);
        }
        p.WaitForExit();
        return (p.ExitCode, output.Result, error.Result);
    }
}
