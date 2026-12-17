package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/** The package: its version, its name, its publish guard, its legal files and its public surface. */
class PackageTest {
    private static Path dir() {
        return Fixtures.repoRoot().resolve("clients").resolve("java");
    }

    private static String read(Path p) throws IOException {
        return Files.readString(p, StandardCharsets.UTF_8);
    }

    /** The project's own version, the child of the root element, not a dependency's or a plugin's. */
    private static String pomVersion(String pom) {
        String top = pom.replaceAll("(?s)<parent>.*?</parent>|<dependencies>.*|<build>.*", "");
        Matcher m = Pattern.compile("<version>([^<]+)</version>").matcher(top);
        assertTrue(m.find(), "pom.xml has no version");
        return m.group(1);
    }

    @Test
    void theVersionIsThePomsAndAReleaseVersion() throws IOException {
        String pom = read(dir().resolve("pom.xml"));
        assertEquals(Constants.SDK_VERSION, pomVersion(pom));
        assertTrue(Constants.SDK_VERSION.matches("\\d+\\.\\d+\\.\\d+(-[0-9A-Za-z.-]+)?"), Constants.SDK_VERSION);
        assertTrue(pom.contains("<groupId>ai.signalgate</groupId>"));
        assertTrue(pom.contains("<artifactId>signalgate-oss</artifactId>"));
        assertTrue(Constants.userAgent().startsWith(Constants.SDK_NAME + "/" + Constants.SDK_VERSION + " (java/"));
        assertEquals("darwin", Constants.osToken("Mac OS X"));
        assertEquals("windows", Constants.osToken("Windows 11"));
        assertEquals("linux", Constants.osToken("Linux"));
        assertEquals("freebsd", Constants.osToken("FreeBSD"));
        assertEquals("sunos", Constants.osToken("Sun OS"));
    }

    /**
     * No publish guard since the first public release, and the build signs and uploads nothing (the release
     * workflow's maven job does) and has no runtime dependency.
     */
    @Test
    void noPublishGuardAndNoRuntimeDependency() throws IOException {
        String pom = read(dir().resolve("pom.xml"));
        assertFalse(pom.contains("maven.deploy.skip"), "the publish guard came back");
        for (String banned : new String[] {"<distributionManagement>", "gpg", "central-publishing", "<repositories>",
                "<pluginRepositories>", "<mirrors>", "SNAPSHOT"}) {
            assertFalse(pom.contains(banned), banned);
        }
        String deps = pom.substring(pom.indexOf("<dependencies>"), pom.indexOf("</dependencies>"));
        assertEquals(1, deps.split("<dependency>", -1).length - 1, "one dependency");
        assertTrue(deps.contains("<scope>test</scope>"));
        assertEquals("<settings/>", read(dir().resolve("maven-settings.xml")).replaceAll("(?s)<!--.*?-->|<\\?xml[^>]*\\?>", "").strip());
    }

    /**
     * What Maven Central requires of the pom (a name, a description, a url, a licence, the developers and the scm)
     * and beside the jar (the sources and javadoc jars, which the build makes with pinned plugins).
     */
    @Test
    void whatMavenCentralRequires() throws IOException {
        String pom = read(dir().resolve("pom.xml"));
        String top = pom.replaceAll("(?s)<dependencies>.*|<build>.*", "");
        for (String needed : new String[] {"<name>SignalGate Open Source Java client</name>", "<description>",
                "<url>https://github.com/SignalGate/signalgate</url>", "<licenses>", "<name>Apache-2.0</name>",
                "<developers>", "<developer>", "<scm>", "<connection>scm:git:https://github.com/SignalGate/signalgate.git</connection>",
                "<developerConnection>", "<url>https://github.com/SignalGate/signalgate/tree/main/clients/java</url>"}) {
            assertTrue(top.contains(needed), needed);
        }
        for (String plugin : new String[] {"maven-source-plugin", "maven-javadoc-plugin"}) {
            Matcher m = Pattern.compile("<artifactId>" + plugin + "</artifactId>\\s*<version>([0-9.]+)</version>").matcher(pom);
            assertTrue(m.find(), plugin + " is not pinned to a release");
        }
        assertTrue(pom.contains("<goal>jar-no-fork</goal>") && pom.contains("<failOnWarnings>true</failOnWarnings>"));
    }

    /**
     * The client carries LICENSE and NOTICE, and the jar too. That they are
     * the repository's, byte for byte, is the root module's test
     * (internal/ci TestLegalFiles_PackageCopies), so this suite reads no
     * file of the repository root for it.
     */
    @Test
    void thePackageCarriesItsLegalFiles() throws IOException {
        for (String f : new String[] {"LICENSE", "NOTICE"}) {
            assertTrue(Files.size(dir().resolve(f)) > 0, f);
            assertTrue(Files.exists(dir().resolve("target/classes/META-INF/" + f)), "the jar's META-INF lacks " + f);
        }
        assertTrue(read(dir().resolve(".gitattributes")).contains("* text=auto eol=lf"));
    }

    /** The public surface: these types and no other. */
    @Test
    void thePublicSurface() throws Exception {
        Set<String> got = new TreeSet<>();
        try (var files = Files.list(Paths.get(Client.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                .resolve("ai/signalgate/oss"))) {
            for (Path p : files.toList()) {
                String n = p.getFileName().toString();
                if (!n.endsWith(".class")) {
                    continue;
                }
                Class<?> k = Class.forName("ai.signalgate.oss." + n.substring(0, n.length() - 6));
                if (Modifier.isPublic(k.getModifiers())) {
                    got.add(k.getSimpleName());
                }
            }
        }
        assertEquals(new TreeSet<>(List.of("CheckResult", "CheckTimeoutException", "Client", "Builder", "ClientException",
                "ConfigException", "Constants", "Detail", "DiscardLogger", "Event", "HttpResponse", "HttpTransport",
                "MalformedResponseException", "Metrics", "NetworkException", "PostOptions", "ServerException", "Transport")), got);
        assertTrue(ClientException.class.isSealed());
        assertEquals(Set.of(ConfigException.class, CheckTimeoutException.class, NetworkException.class, ServerException.class),
                Set.copyOf(Arrays.asList(ClientException.class.getPermittedSubclasses())));
    }
}
