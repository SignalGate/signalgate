using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace SignalGate.Oss.Tests;

/// <summary>The package: its version, its publish guard, its dependencies, its legal files and its public surface.</summary>
public sealed class PackageTest
{
    private static string Dir(params string[] parts) => Path.Combine([Fixtures.RepoRoot(), "clients", "dotnet", .. parts]);

    private static XElement Project() => XDocument.Load(Dir("src", "SignalGate.Oss", "SignalGate.Oss.csproj")).Root!;

    /// <summary>The constant, the project's Version and the assembly agree, on a release version.</summary>
    [Fact]
    public void TheVersionIsTheProjectsAndAReleaseVersion()
    {
        string version = Project().Elements("PropertyGroup").Elements("Version").Single().Value;
        Assert.Equal(Constants.SdkVersion, version);
        Assert.Matches(@"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$", Constants.SdkVersion);
        Assert.Equal(version, typeof(Client).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion);
        // The release's reader takes this one line form.
        string constants = File.ReadAllText(Dir("src", "SignalGate.Oss", "Constants.cs"));
        Assert.Single(Regex.Matches(constants, @"(?m)^    public const string SdkVersion = ""([^""\\]*)""; // set by make set-version$"));
        Assert.Single(Regex.Matches(constants, @"\bSdkVersion\s*="));
    }

    /// <summary>The project is not packable until the first public release, and the library has no package dependency.</summary>
    [Fact]
    public void ThePublishGuardAndNoRuntimeDependency()
    {
        XElement p = Project();
        Assert.Equal("false", p.Elements("PropertyGroup").Elements("IsPackable").Single().Value);
        Assert.Empty(p.Descendants("PackageReference"));
        Assert.Empty(p.Descendants("FrameworkReference"));
        Assert.Equal("SignalGate.Oss", p.Elements("PropertyGroup").Elements("PackageId").Single().Value);
        Assert.Equal("net10.0", p.Elements("PropertyGroup").Elements("TargetFramework").Single().Value);
        Assert.DoesNotContain(p.Descendants(), e => e.Name.LocalName is "SignAssembly" or "AssemblyOriginatorKeyFile" or "PublicSign");
        string runtime = RuntimeEnvironment.GetRuntimeDirectory();
        foreach (AssemblyName a in typeof(Client).Assembly.GetReferencedAssemblies())
        {
            Assert.True(File.Exists(Path.Combine(runtime, a.Name + ".dll")), a.Name + " is not an assembly of the .NET runtime");
        }
        Assert.Empty(typeof(Client).Assembly.GetName().GetPublicKeyToken() ?? []);
        // No assembly of another SignalGate package is near the suite.
        Assert.False(File.Exists(Path.Combine(AppContext.BaseDirectory, "SignalGate.dll")));
        foreach (string proj in Directory.EnumerateFiles(Dir(), "*.csproj", SearchOption.AllDirectories))
        {
            foreach (XElement r in XDocument.Load(proj).Descendants("PackageReference"))
            {
                Assert.False(((string?)r.Attribute("Include") ?? "").StartsWith("SignalGate", StringComparison.OrdinalIgnoreCase), proj);
            }
        }
    }

    /// <summary>
    /// The client carries LICENSE and NOTICE with LF endings on every
    /// checkout (its .gitattributes keeps them so, where Git for Windows
    /// checks the root's out with CRLF), and they go into the package. That
    /// they are the repository's, byte for byte, is the root module's test
    /// (internal/ci TestLegalFiles_PackageCopies), so this suite reads no
    /// file of the repository root for it.
    /// </summary>
    [Fact]
    public void ThePackageCarriesItsLegalFiles()
    {
        foreach (string name in new[] { "LICENSE", "NOTICE" })
        {
            byte[] copy = File.ReadAllBytes(Dir(name));
            Assert.NotEmpty(copy);
            Assert.DoesNotContain((byte)'\r', copy);
            Assert.Contains(Project().Descendants("None"), n => (string?)n.Attribute("Include") == "../../" + name && (string?)n.Attribute("Pack") == "true");
        }
    }

    /// <summary>Every file of the client is checked out with LF endings, so the Windows legs see the bytes the tests and the format check expect.</summary>
    [Fact]
    public void TheLineEndings()
    {
        Assert.Contains("* text=auto eol=lf", File.ReadAllLines(Dir(".gitattributes")));
        Assert.Contains("end_of_line = lf", File.ReadAllLines(Dir(".editorconfig")));
    }

    [Fact]
    public void TheUserAgent()
    {
        Assert.Matches("^signalgate-oss-dotnet/" + Regex.Escape(Constants.SdkVersion) + @" \(dotnet/[0-9]+\.[0-9]+\.[0-9]+[^ ;()]*; [a-z0-9._-]+\)$", Constants.UserAgent());
        Assert.Equal("signalgate-oss-dotnet", Constants.SdkName);
    }

    /// <summary>The public surface, pinned: a new public type is a decision.</summary>
    [Fact]
    public void ThePublicSurface()
    {
        string[] types = [.. typeof(Client).Assembly.GetExportedTypes().Select(t => t.FullName!).Order(StringComparer.Ordinal)];
        Assert.Equal(
        [
            "SignalGate.Oss.CheckResult",
            "SignalGate.Oss.CheckTimeoutException",
            "SignalGate.Oss.Client",
            "SignalGate.Oss.ClientException",
            "SignalGate.Oss.ClientOptions",
            "SignalGate.Oss.ConfigException",
            "SignalGate.Oss.ConsoleLogger",
            "SignalGate.Oss.Constants",
            "SignalGate.Oss.Detail",
            "SignalGate.Oss.DiscardLogger",
            "SignalGate.Oss.Event",
            "SignalGate.Oss.HttpResponse",
            "SignalGate.Oss.HttpTransport",
            "SignalGate.Oss.IClientLogger",
            "SignalGate.Oss.ITransport",
            "SignalGate.Oss.MalformedResponseException",
            "SignalGate.Oss.Metrics",
            "SignalGate.Oss.NetworkException",
            "SignalGate.Oss.PostOptions",
            "SignalGate.Oss.ServerException",
        ], types);
        // The set of errors is closed: no public or protected constructor of the root or of ServerException.
        foreach (Type t in new[] { typeof(ClientException), typeof(ServerException), typeof(ConfigException), typeof(MalformedResponseException) })
        {
            Assert.DoesNotContain(t.GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance), c => c.IsPublic || c.IsFamily);
        }
        Assert.True(typeof(Client).IsSealed && typeof(HttpTransport).IsSealed && typeof(Event).IsSealed && typeof(CheckResult).IsSealed);
        Assert.True(typeof(IDisposable).IsAssignableFrom(typeof(Client)) && typeof(IAsyncDisposable).IsAssignableFrom(typeof(Client)));
        Assert.Equal(typeof(Metrics), typeof(Client).GetMethod("Metrics")!.ReturnType);
    }
}
