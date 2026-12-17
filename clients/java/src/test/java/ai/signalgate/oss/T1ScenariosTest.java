package ai.signalgate.oss;

import static ai.signalgate.oss.Fixtures.list;
import static ai.signalgate.oss.Fixtures.map;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The T1 runner of this client: every scenario of t1-scenarios.v1.json against
 * a real signalgate serve. The repository's T1 harness (the Go test
 * TestClients_T1, run by {@code make test-clients-t1}) boots the server, makes
 * the scenarios' setup, key and rule, resolves each scenario for this client
 * (the server's base URL, the API keys, freshly sealed envelopes, the user_id
 * {@code t1-java-<scenario>}) into a file, and runs this class through Maven's
 * profile t1 with SIGNALGATE_T1_SCENARIOS naming it; afterwards it checks the
 * rows the server stored. The expectations are read here, from the fixture in
 * place.
 *
 * <p>The tag t1 keeps it out of the default suite. Run without the harness's
 * file, it fails rather than skips.
 */
@Tag("t1")
class T1ScenariosTest {
    static final String SCENARIOS_VAR = "SIGNALGATE_T1_SCENARIOS";
    /**
     * The file this runner appends the name of each completed scenario to (one
     * per line, once every check of the scenario passed); the harness requires
     * every scenario of the fixture there, in its order.
     */
    static final String RESULTS_VAR = "SIGNALGATE_T1_RESULTS";

    private static Map<String, Map<String, Object>> resolved;
    private static Path results;

    @BeforeAll
    static void load() {
        String path = System.getenv(SCENARIOS_VAR);
        if (path == null || path.isEmpty()) {
            fail(SCENARIOS_VAR + " is not set: this runner is started by the T1 harness (make test-clients-t1), which boots a "
                    + "real signalgate serve and resolves the scenarios for it");
        }
        String res = System.getenv(RESULTS_VAR);
        if (res == null || res.isEmpty()) {
            fail(RESULTS_VAR + " is not set: the T1 harness names the file of completed scenarios");
        }
        results = Paths.get(res);
        Map<String, Object> f = Fixtures.members(Fixtures.load(Paths.get(path)), path,
                List.of("contract", "version", "lang", "scenarios"), List.of());
        if (!"client-t1-resolved".equals(f.get("contract")) || Fixtures.integer(f.get("version")) != 1
                || !"java".equals(f.get("lang"))) {
            fail(path + ": " + f.get("contract") + " " + f.get("version") + " for " + f.get("lang"));
        }
        List<String> want = new ArrayList<>();
        for (Object o : list(Fixtures.loadT1().get("scenarios"))) {
            want.add((String) map(o).get("name"));
        }
        resolved = new LinkedHashMap<>();
        int i = 0;
        for (Object o : list(f.get("scenarios"))) {
            Map<String, Object> s = Fixtures.members(o, "scenarios[" + i++ + "]", List.of("name", "base_url", "api_key", "event"),
                    List.of());
            resolved.put((String) s.get("name"), s);
        }
        if (!want.equals(new ArrayList<>(resolved.keySet()))) {
            fail("the resolved scenarios " + resolved.keySet() + " are not the fixture's " + want);
        }
    }

    static Stream<Arguments> scenarios() {
        List<Arguments> out = new ArrayList<>();
        for (Object o : list(Fixtures.loadT1().get("scenarios"))) {
            Map<String, Object> sc = map(o);
            out.add(Arguments.of(sc.get("name"), sc));
        }
        return out.stream();
    }

    /**
     * The scenario's calls on a fresh client with the default options, closed
     * with a 2 s deadline at once (so a log is delivered by close's drain, not by
     * a wait before it), then each outcome and the WARN lines compared with the
     * fixture's expectation, and the two counters that follow from it read after
     * close, summed over the calls. A log is sent when close left no drop; the
     * harness then checks what the server stored.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("scenarios")
    void scenario(String name, Map<String, Object> sc) throws IOException {
        Map<String, Object> r = resolved.get(name);
        Event ev = Fixtures.fixtureEvent(map(r.get("event")), Instant.now(), s -> s, false);
        for (String text : new String[] {ev.userId(), ev.envelope() == null ? "" : ev.envelope()}) {
            assertTrue(!text.startsWith("$") && !text.contains("$lang"), "the harness left the directive " + text + " unresolved");
        }
        assertTrue(ev.userId().startsWith("t1-java-"), "user_id " + ev.userId() + " is not this client's");
        int calls = sc.get("calls") == null ? 1 : Fixtures.integer(sc.get("calls"));
        Map<String, Object> exp = map(sc.get("expect"));
        CaptureLogger logs = new CaptureLogger();
        List<String> errs = new ArrayList<>();
        Client client = Client.builder((String) r.get("base_url"), (String) r.get("api_key")).logger(logs).build();
        int first = -1;
        try {
            for (int i = 0; i < calls; i++) {
                if (sc.get("call").equals("check")) {
                    CheckResult res = null;
                    Throwable err = null;
                    try {
                        res = client.check(ev);
                    } catch (ServerException e) {
                        err = e;
                    }
                    for (String e : Fixtures.checkOutcome(exp, res, err)) {
                        errs.add("call " + (i + 1) + ": " + e);
                    }
                } else if (sc.get("call").equals("log")) {
                    client.log(ev);
                } else {
                    fail("call " + sc.get("call"));
                }
                if (first < 0) {
                    first = logs.count(Level.WARNING);
                }
            }
        } finally {
            client.close(Duration.ofSeconds(2));
        }
        Metrics m = client.metrics();
        if (sc.get("call").equals("log")) {
            errs.addAll(Fixtures.logOutcome(exp, m, calls));
        } else {
            errs.addAll(Fixtures.failedOpenOutcome(exp, m, calls));
        }
        int n = logs.count(Level.WARNING);
        if (sc.get("call").equals("log")) {
            first = n;
        }
        errs.addAll(Fixtures.warnOutcome(exp.get("warn"), first, n));
        if (!errs.isEmpty()) {
            fail(name + ":\n" + String.join("\n", errs) + "\n" + logs.dump());
        }
        Files.writeString(results, name + "\n", StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND,
                StandardOpenOption.WRITE);
    }
}
