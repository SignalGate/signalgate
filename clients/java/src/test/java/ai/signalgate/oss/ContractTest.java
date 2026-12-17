package ai.signalgate.oss;

import static ai.signalgate.oss.Fixtures.list;
import static ai.signalgate.oss.Fixtures.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The shared contract fixtures through the real HTTP transport: every answer
 * comes from a local stub server.
 */
class ContractTest {
    private static final String LANG = "java";

    private static Client client(String baseUrl, CaptureLogger logs) {
        return Client.builder(baseUrl, Fixtures.TEST_API_KEY).logger(logs).logRetryBaseMs(1).build();
    }

    @Test
    void theConstantsAreTheFixtures() {
        Map<String, Object> req = Fixtures.loadRequests();
        Map<String, Object> paths = map(req.get("paths"));
        assertEquals("/v1/check", paths.get("check"));
        assertEquals("/v1/log", paths.get("log"));
        assertEquals("v1", Constants.API_VERSION);
        Map<String, Object> resp = Fixtures.loadResponses();
        assertEquals(resp.get("hint"), Constants.BASE_URL_HINT);
        assertEquals(Fixtures.integer(resp.get("max_answer_bytes")), Constants.MAX_ANSWER_BYTES);
        assertEquals("signalgate-oss-" + LANG, Constants.SDK_NAME);
    }

    /**
     * Every event of requests.v1.json, given to check and to log, with an
     * explicit timestamp both as text and as an OffsetDateTime at +03:00, reaches
     * the stub as exactly the fixture's wire body, at the fixture's path, with the
     * fixture's headers on every attempt and none of the forbidden ones. The log
     * side answers 503 first, so the retry is seen to resend the same bytes with a
     * fresh X-Request-Id. The stub refuses a body over the server's 64 KiB cap
     * with its 413, so an envelope sent as given where the fixture replaces it
     * fails here as it would against the server.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("requestCases")
    void requests(String name, Map<String, Object> f, Map<String, Object> c, String route, boolean nativeTime) throws Exception {
        try {
            requestCase(f, c, route, nativeTime);
        } catch (AssertionError e) {
            throw new AssertionError(name + ": " + e.getMessage(), e);
        }
    }

    static Stream<Arguments> requestCases() {
        Map<String, Object> f = Fixtures.loadRequests();
        List<Arguments> out = new ArrayList<>();
        for (Object o : list(f.get("cases"))) {
            Map<String, Object> c = map(o);
            for (String route : List.of("check", "log")) {
                for (boolean nativeTime : new boolean[] {false, true}) {
                    out.add(Arguments.of(route + "/" + c.get("name") + (nativeTime ? " (OffsetDateTime)" : ""), f, c, route,
                            nativeTime));
                }
            }
        }
        return out.stream();
    }

    private static void requestCase(Map<String, Object> f, Map<String, Object> c, String route, boolean nativeTime)
            throws Exception {
        Instant now = Instant.now().minus(Duration.ofMinutes(1)).truncatedTo(ChronoUnit.MILLIS);
        CaptureLogger logs = new CaptureLogger();
        try (Stub s = new Stub(Stub.withBodyCap((ex, r, n) -> {
                    if (route.equals("check")) {
                        Stub.verdict(ex, r, "allow", null);
                    } else if (n == 1) {
                        Stub.error(ex, r, 503, "INTERNAL_ERROR", "try again");
                    } else {
                        Stub.accepted(ex, r);
                    }
                }));
                Client client = client(s.url(), logs)) {
            Event ev = Fixtures.fixtureEvent(map(c.get("event")), now, Fixtures::resolveFill, nativeTime);
            Instant before = Instant.now();
            int wantAttempts = 1;
            if (route.equals("check")) {
                CheckResult res = client.check(ev);
                if (res.failedOpen() || !Fixtures.TEST_CHECK_ID.equals(res.checkId())) {
                    fail("check = " + res + ", want the stub's verdict\n" + logs.dump());
                }
            } else {
                wantAttempts = 2;
                client.log(ev);
                if (!Fixtures.waitFor(Duration.ofSeconds(5), () -> s.count() == 2)) {
                    fail("the stub got " + s.count() + " log requests, want 2\n" + logs.dump());
                }
                client.close(Duration.ofSeconds(2));
                if (Fixtures.dropped(client.metrics()) != 0) {
                    fail("the log was not sent: " + client.metrics() + "\n" + logs.dump());
                }
            }
            Instant after = Instant.now();
            List<Stub.Request> reqs = s.requests();
            assertEquals(wantAttempts, reqs.size(), "requests");
            String path = (String) map(f.get("paths")).get(route);
            List<String> errs = new ArrayList<>();
            for (int i = 0; i < reqs.size(); i++) {
                Stub.Request r = reqs.get(i);
                if (!r.method().equals("POST") || !r.path().equals(path)) {
                    errs.add("attempt " + (i + 1) + ": " + r.method() + " " + r.path() + ", want POST " + path);
                }
                errs.addAll(checkHeaders(f, r));
                errs.addAll(checkWire(c.get("wire"), r.body(), now, before, after));
            }
            Map<String, Object> wire = map(c.get("wire"));
            long replaced = 0;
            if (wire.get("envelope") != null && !Fixtures.resolveFill((String) wire.get("envelope")).equals(ev.envelope())) {
                replaced = 1;
            }
            long warned = logs.lines().stream()
                    .filter(l -> l.level() == Level.WARNING && l.text().contains("was replaced by a fixed oversized one")).count();
            if (warned != replaced) {
                errs.add(warned + " WARN lines of a replaced envelope, want " + replaced);
            }
            if (route.equals("log")) {
                if (!Arrays.equals(reqs.get(0).body(), reqs.get(1).body())) {
                    errs.add("the retry sent another body");
                }
                if (reqs.get(0).header("X-Request-Id").equals(reqs.get(1).header("X-Request-Id"))) {
                    errs.add("the retry reused its X-Request-Id");
                }
            }
            if (!errs.isEmpty()) {
                fail(String.join("\n", errs));
            }
        }
    }

    /** One request's headers against the fixture's. */
    static List<String> checkHeaders(Map<String, Object> f, Stub.Request r) {
        List<String> errs = new ArrayList<>();
        map(f.get("headers")).forEach((name, w) -> {
            String want = (String) w;
            String got = r.header(name);
            switch (name) {
                case "Authorization":
                    if (!want.equals("Bearer $api_key") || !("Bearer " + Fixtures.TEST_API_KEY).equals(got)) {
                        errs.add("Authorization = " + got + ", want " + want + " with the client's key");
                    }
                    break;
                case "Content-Type":
                    String mt = got == null ? "" : got.split(";", 2)[0].strip().toLowerCase(Locale.ROOT);
                    if (!mt.equals(want)) {
                        errs.add("Content-Type = " + got + ", want the media type " + want);
                    }
                    break;
                case "User-Agent":
                    String product = want.replace("$lang", LANG).replace("$version", Constants.SDK_VERSION);
                    if (got == null || !(got.equals(product) || got.startsWith(product + " "))) {
                        errs.add("User-Agent = " + got + ", want the product " + product + " first");
                    }
                    break;
                case "X-Request-Id":
                    if (!want.equals("$request_id") || got == null || !Fixtures.REQUEST_ID.matcher(got).matches()) {
                        errs.add("X-Request-Id = " + got + ", want a fresh 1 to 64 characters of [A-Za-z0-9._-]");
                    }
                    break;
                default:
                    errs.add("header " + name + ": no rule in this test for the fixture's value " + want);
            }
        });
        for (Object h : list(f.get("forbidden_headers"))) {
            if (r.headers().containsKey((String) h)) {
                errs.add("forbidden header " + h + " sent");
            }
        }
        return errs;
    }

    /**
     * A request body against the fixture's wire: {@code $now} is now in the client
     * form, {@code $client_now} the client's own clock between before and after
     * (within 5 s).
     */
    static List<String> checkWire(Object wireRaw, byte[] body, Instant now, Instant before, Instant after) {
        Map<String, Object> want = new LinkedHashMap<>(map(TestJson.parse(TestJson.write(wireRaw))));
        Object gotRaw;
        try {
            gotRaw = TestJson.parse(body);
        } catch (RuntimeException e) {
            return List.of("the body is not one JSON value: " + e + ": " + abbreviate(body));
        }
        if (!(gotRaw instanceof Map)) {
            return List.of("the body is not an object: " + abbreviate(body));
        }
        Map<String, Object> got = map(gotRaw);
        List<String> errs = new ArrayList<>();
        if (want.get("envelope") instanceof String e) {
            want.put("envelope", Fixtures.resolveFill(e));
        }
        Object ts = want.get("timestamp");
        if ("$now".equals(ts)) {
            want.put("timestamp", Fixtures.clientTime(now));
        } else if ("$client_now".equals(ts)) {
            Object g = got.get("timestamp");
            if (!(g instanceof String gs) || !Fixtures.CLIENT_TIME.matcher(gs).matches()) {
                errs.add("timestamp " + g + " is not UTC RFC 3339 with three fractional digits and Z");
            } else {
                Instant t = Instant.parse(gs);
                if (t.isBefore(before.minusSeconds(5)) || t.isAfter(after.plusSeconds(5))) {
                    errs.add("timestamp " + gs + " is not the client's now (the call ran between " + before + " and " + after + ")");
                }
            }
            want.put("timestamp", g);
        }
        String d = TestJson.diff("body", want, got);
        if (d != null) {
            errs.add(d + "\n got: " + abbreviate(body));
        }
        return errs;
    }

    private static String abbreviate(byte[] b) {
        String s = new String(b, StandardCharsets.UTF_8);
        return s.length() > 300 ? s.substring(0, 300) + "..." : s;
    }

    /**
     * Every answer of responses.v1.json, served by the stub, gives the fixture's
     * outcome: the result or the exception of check (twice, so a once-only
     * warning is seen not to repeat), or the fate of a log after close, with the
     * attempts, the WARN lines and the two counters that follow from the
     * expectation. The log retry base is 1 ms; every other option is the default.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("responseCases")
    void responses(String name, Map<String, Object> c) throws Exception {
        try {
            responseCase(c);
        } catch (AssertionError e) {
            throw new AssertionError(name + ": " + e.getMessage(), e);
        }
    }

    static Stream<Arguments> responseCases() {
        Map<String, Object> f = Fixtures.loadResponses();
        List<Arguments> out = new ArrayList<>();
        for (Object o : list(f.get("cases"))) {
            Map<String, Object> c = map(o);
            out.add(Arguments.of(c.get("name"), c));
        }
        return out.stream();
    }

    private static void responseCase(Map<String, Object> c) throws Exception {
        String body = Fixtures.answerBody(c);
        if (c.containsKey("body_bytes")) {
            assertEquals(Fixtures.integer(c.get("body_bytes")), body.getBytes(StandardCharsets.UTF_8).length, "answer length");
        }
        String wantPath = c.get("path") != null ? (String) c.get("path") : "/v1/" + c.get("route");
        int status = Fixtures.integer(c.get("status"));
        Map<String, String> headers = new TreeMap<>();
        map(c.get("headers")).forEach((k, v) -> headers.put(k, (String) v));
        List<String> errs = new ArrayList<>();
        CaptureLogger logs = new CaptureLogger();
        Map<String, Object> exp = map(c.get("expect"));
        try (Stub s = new Stub((ex, r, n) -> {
                    if (!r.path().equals(wantPath)) {
                        synchronized (errs) {
                            errs.add("request to " + r.path() + ", want " + wantPath);
                        }
                    }
                    Stub.answer(ex, status, headers, body);
                });
                Client client = client(s.url() + Fixtures.prefix(c), logs)) {
            Metrics m = client.metrics();
            Object attempts = exp.get("attempts");
            switch ((String) c.get("route")) {
                case "check": {
                    CheckResult res = null;
                    Throwable err = null;
                    try {
                        res = client.check(Fixtures.sampleEvent());
                    } catch (ClientException e) {
                        err = e;
                    }
                    errs.addAll(Fixtures.checkOutcome(exp, res, err));
                    errs.addAll(Fixtures.failedOpenOutcome(exp, m, 1));
                    if (attempts != null && s.count() != Fixtures.integer(attempts)) {
                        errs.add(s.count() + " requests, want " + attempts);
                    }
                    int first = logs.count(Level.WARNING);
                    res = null;
                    err = null;
                    try {
                        res = client.check(Fixtures.sampleEvent());
                    } catch (ClientException e) {
                        err = e;
                    }
                    for (String e : Fixtures.checkOutcome(exp, res, err)) {
                        errs.add("second call: " + e);
                    }
                    errs.addAll(Fixtures.warnOutcome(exp.get("warn"), first, logs.count(Level.WARNING)));
                    break;
                }
                case "log": {
                    client.log(Fixtures.sampleEvent());
                    // A send is seen at the stub and a drop in its counter; close then ends the attempt in flight.
                    boolean sent = "sent".equals(exp.get("log"));
                    if (!Fixtures.waitFor(Duration.ofSeconds(10), () -> sent ? s.count() >= 1 : Fixtures.dropped(m) >= 1)) {
                        fail("the log reached no outcome: " + s.count() + " requests, " + m.snapshot() + "\n" + logs.dump());
                    }
                    client.close(Duration.ofSeconds(2));
                    errs.addAll(Fixtures.logOutcome(exp, m, 1));
                    if (attempts != null && s.count() != Fixtures.integer(attempts)) {
                        errs.add(s.count() + " requests, want " + attempts);
                    }
                    int n = logs.count(Level.WARNING);
                    errs.addAll(Fixtures.warnOutcome(exp.get("warn"), n, n));
                    break;
                }
                default:
                    fail("unknown route " + c.get("route"));
            }
        }
        if (!errs.isEmpty()) {
            fail(String.join("\n", errs) + "\n" + logs.dump());
        }
    }
}
