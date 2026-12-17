package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.StringWriter;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The README's complete check-and-log example is compiled against this client
 * (on the floor release, every lint a warning that fails) and its gate is run
 * against a stub: a block refuses the signup, an allow lets it through and
 * logs the completed step.
 */
class ReadmeTest {
    private static String example() throws Exception {
        String readme = Files.readString(Fixtures.repoRoot().resolve("clients/java/README.md"), StandardCharsets.UTF_8);
        Matcher m = Pattern.compile("```java\n(.*?)```", Pattern.DOTALL).matcher(readme);
        while (m.find()) {
            if (m.group(1).contains("public final class SignupGate")) {
                return m.group(1);
            }
        }
        throw new AssertionError("README.md has no complete example (a java block with the class SignupGate)");
    }

    @Test
    void theCompleteExampleCompilesAndRuns(@TempDir Path tmp) throws Exception {
        String src = example();
        assertFalse(src.contains("getRemoteAddress") || src.contains("RemoteAddr"), "the example reads a connection's address");
        Path file = tmp.resolve("SignupGate.java");
        Files.writeString(file, src, StandardCharsets.UTF_8);
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertNotNull(javac, "this test needs a JDK, not a JRE");
        Path classes = Path.of(Client.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        StringWriter out = new StringWriter();
        boolean ok = javac.getTask(out, null, null, List.of("--release", "17", "-Xlint:all", "-Werror", "-classpath",
                classes.toString(), "-d", tmp.toString()), null, javac.getStandardFileManager(null, null, StandardCharsets.UTF_8)
                .getJavaFileObjects(file)).call();
        assertTrue(ok, "the README example does not compile:\n" + out);

        try (URLClassLoader loader = new URLClassLoader(new URL[] {tmp.toUri().toURL()}, getClass().getClassLoader())) {
            Class<?> gate = loader.loadClass("SignupGate");
            Constructor<?> ctor = gate.getConstructor(Client.class);
            Method signup = gate.getMethod("signup", String.class, String.class, String.class, String.class);
            for (String action : new String[] {"block", "allow"}) {
                try (Stub s = new Stub((ex, r, n) -> {
                    if (r.path().endsWith("/check")) {
                        Stub.verdict(ex, r, action, null);
                    } else {
                        Stub.accepted(ex, r);
                    }
                }); Client client = Client.builder(s.url(), Fixtures.TEST_API_KEY).logger(new CaptureLogger()).build()) {
                    Object g = ctor.newInstance(client);
                    boolean allowed = (Boolean) signup.invoke(g, "user@example.com", "203.0.113.7", "sgo1.a", "sgo1.b");
                    assertEquals(action.equals("allow"), allowed);
                    if (allowed) {
                        assertTrue(Fixtures.waitFor(Duration.ofSeconds(5), () -> s.count() == 2));
                        assertEquals("/v1/log", s.requests().get(1).path());
                        assertTrue(s.requests().get(1).text().contains("\"envelope\":\"sgo1.b\""));
                        assertTrue(s.requests().get(1).text().contains("\"method\":\"signup\""), "the log names the step");
                    } else {
                        assertEquals(1, s.count(), "a blocked signup logs nothing");
                    }
                }
            }
        }
    }
}
