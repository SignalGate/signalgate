package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The shared contract fixtures of the repository's testdata/contract, read in
 * place: the tests walk up from the working directory to the go.mod that
 * declares the repository's module. A missing directory or file fails the test;
 * nothing is skipped. The loaders are strict: an unknown or missing member, a
 * duplicate member or data after the value fails.
 */
final class Fixtures {
    private Fixtures() {}

    static final String ROOT_MODULE = "github.com/SignalGate/signalgate";
    static final String TEST_API_KEY = "sgk_test-placeholder";
    static final String TEST_CHECK_ID = "019a7c2e-5b1f-7d3a-9c4e-2f6b8a1d3e57";
    static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    static final Pattern UUIDV7 = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
    static final Pattern CLIENT_TIME = Pattern.compile("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z");

    static Path repoRoot() {
        Path dir = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        while (dir != null) {
            Path mod = dir.resolve("go.mod");
            if (Files.isRegularFile(mod) && ROOT_MODULE.equals(modulePath(mod))) {
                return dir;
            }
            dir = dir.getParent();
        }
        return fail("no go.mod declaring " + ROOT_MODULE + " above the working directory: the contract fixtures cannot be read");
    }

    private static String modulePath(Path gomod) {
        try {
            for (String line : Files.readAllLines(gomod, StandardCharsets.UTF_8)) {
                String[] f = line.trim().split("\\s+");
                if (f.length >= 2 && f[0].equals("module")) {
                    return f[1].replace("\"", "");
                }
            }
        } catch (IOException e) {
            return null;
        }
        return null;
    }

    static Path contractDir(String sub) {
        Path dir = repoRoot().resolve("testdata").resolve("contract").resolve(sub);
        if (!Files.isDirectory(dir)) {
            fail("contract fixture directory " + dir + " is missing");
        }
        return dir;
    }

    static Object load(Path p) {
        try {
            return TestJson.parse(Files.readAllBytes(p));
        } catch (IOException | RuntimeException e) {
            return fail("fixture " + p + ": " + e);
        }
    }

    /** {@code obj} as an object with every required member and none outside required and optional. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> members(Object obj, String where, List<String> required, List<String> optional) {
        if (!(obj instanceof Map)) {
            fail(where + ": want an object, got " + obj);
        }
        Map<String, Object> m = (Map<String, Object>) obj;
        for (String r : required) {
            if (!m.containsKey(r)) {
                fail(where + ": missing member " + r);
            }
        }
        Set<String> known = new HashSet<>(required);
        known.addAll(optional);
        for (String k : m.keySet()) {
            if (!known.contains(k)) {
                fail(where + ": unknown member " + k);
            }
        }
        return m;
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object o) {
        return o == null ? List.of() : (List<Object>) o;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    static int integer(Object o) {
        return ((BigDecimal) o).intValueExact();
    }

    private static final List<String> EXPECT = List.of("result", "raises", "log", "reason", "attempts", "warn");
    private static final List<String> RESULT = List.of("action", "is_block", "check_id", "envelope_error",
            "processing_time_us", "request_id", "failed_open");
    private static final List<String> RAISES = List.of("message_contains", "status", "code", "hint", "details", "request_id");
    private static final List<String> EVENT_REQUIRED = List.of("user_id", "ip", "method");
    private static final List<String> EVENT_OPTIONAL = List.of("timestamp", "envelope", "custom");

    private static void checkExpect(Object x, String where) {
        Map<String, Object> e = members(x, where, List.of(), EXPECT);
        if (e.containsKey("result")) {
            members(e.get("result"), where + ".result", List.of(), RESULT);
        }
        if (e.containsKey("raises")) {
            Map<String, Object> r = members(e.get("raises"), where + ".raises", List.of("class"), RAISES);
            int i = 0;
            for (Object d : list(r.get("details"))) {
                members(d, where + ".raises.details[" + i++ + "]", List.of("field", "issue"), List.of("message"));
            }
        }
    }

    static Map<String, Object> loadRequests() {
        Path p = contractDir("clients").resolve("requests.v1.json");
        Map<String, Object> f = members(load(p), p.getFileName().toString(), List.of("contract", "version", "description",
                "directives", "paths", "headers", "forbidden_headers", "cases"), List.of());
        if (!"client-request".equals(f.get("contract")) || integer(f.get("version")) != 1 || list(f.get("cases")).isEmpty()) {
            fail("requests.v1.json: contract " + f.get("contract") + " version " + f.get("version"));
        }
        members(f.get("paths"), "paths", List.of("check", "log"), List.of());
        int i = 0;
        for (Object c : list(f.get("cases"))) {
            Map<String, Object> m = members(c, "cases[" + i + "]", List.of("name", "description", "event", "wire"),
                    List.of("stored_ip", "stored_envelope_error"));
            members(m.get("event"), "cases[" + i + "].event", EVENT_REQUIRED, EVENT_OPTIONAL);
            i++;
        }
        return f;
    }

    static Map<String, Object> loadResponses() {
        Path p = contractDir("clients").resolve("responses.v1.json");
        Map<String, Object> f = members(load(p), p.getFileName().toString(), List.of("contract", "version", "description",
                "directives", "expectations", "hint", "max_answer_bytes", "cases"), List.of());
        if (!"client-response".equals(f.get("contract")) || integer(f.get("version")) != 1 || list(f.get("cases")).isEmpty()) {
            fail("responses.v1.json: contract " + f.get("contract") + " version " + f.get("version"));
        }
        if (!Constants.BASE_URL_HINT.equals(f.get("hint"))) {
            fail("responses.v1.json hint " + f.get("hint") + ", the client's BASE_URL_HINT " + Constants.BASE_URL_HINT);
        }
        if (integer(f.get("max_answer_bytes")) != Constants.MAX_ANSWER_BYTES) {
            fail("responses.v1.json max_answer_bytes " + f.get("max_answer_bytes") + ", the client's " + Constants.MAX_ANSWER_BYTES);
        }
        int i = 0;
        for (Object c : list(f.get("cases"))) {
            Map<String, Object> m = members(c, "cases[" + i + "]", List.of("name", "description", "route", "status", "headers",
                    "documented", "expect"), List.of("path", "body", "raw_body", "body_bytes"));
            if (m.containsKey("body") == m.containsKey("raw_body")) {
                fail("cases[" + i + "] " + m.get("name") + ": exactly one of body and raw_body");
            }
            checkExpect(m.get("expect"), "cases[" + i + "].expect");
            i++;
        }
        return f;
    }

    static Map<String, Object> loadT1() {
        Path p = contractDir("clients").resolve("t1-scenarios.v1.json");
        Map<String, Object> f = members(load(p), p.getFileName().toString(), List.of("contract", "version", "description",
                "directives", "expectations", "setup", "scenarios"), List.of());
        if (!"client-t1".equals(f.get("contract")) || integer(f.get("version")) != 1 || list(f.get("scenarios")).isEmpty()) {
            fail("t1-scenarios.v1.json: contract " + f.get("contract") + " version " + f.get("version"));
        }
        int i = 0;
        for (Object s : list(f.get("scenarios"))) {
            Map<String, Object> m = members(s, "scenarios[" + i + "]", List.of("name", "description", "base_url", "api_key",
                    "call", "event", "expect", "stored"), List.of("calls"));
            members(m.get("event"), "scenarios[" + i + "].event", EVENT_REQUIRED, EVENT_OPTIONAL);
            checkExpect(m.get("expect"), "scenarios[" + i + "].expect");
            i++;
        }
        return f;
    }

    // ------------------------------------------------------------------
    // Directives and events
    // ------------------------------------------------------------------

    static final String FILL = "$fill:";

    /** The string a {@code $fill:<length>:<prefix>:<char>} directive stands for, or s itself. */
    static String resolveFill(String s) {
        if (s == null || !s.startsWith(FILL)) {
            return s;
        }
        String[] parts = s.substring(FILL.length()).split(":", 3);
        if (parts.length != 3 || !parts[0].matches("[0-9]+") || parts[2].codePointCount(0, parts[2].length()) != 1) {
            fail(s.substring(0, Math.min(40, s.length())) + " is not $fill:<length>:<prefix>:<char>");
        }
        int n = Integer.parseInt(parts[0]);
        String prefix = parts[1];
        int pl = prefix.codePointCount(0, prefix.length());
        if (n < pl) {
            fail(s + " is shorter than its prefix");
        }
        return prefix + parts[2].repeat(n - pl);
    }

    /** The client form of a time: UTC RFC 3339 with three fractional digits and Z. */
    static String clientTime(Instant t) {
        return Wire.formatTime(t);
    }

    /**
     * An event from a fixture event (the shared member names). A member absent or
     * null is not set. {@code $now} is {@code now}, passed as client-form text
     * or (nativeTime) as an OffsetDateTime at +03:00, so the conversion to UTC
     * shows; resolve maps the other strings. A fixture number with a fraction
     * or an exponent is a Double, an integer a Long (or a BigInteger past its
     * range).
     */
    static Event fixtureEvent(Map<String, Object> raw, Instant now, Function<String, String> resolve, boolean nativeTime) {
        members(raw, "event", EVENT_REQUIRED, EVENT_OPTIONAL);
        Function<String, String> text = k -> raw.get(k) == null ? null : resolve.apply((String) raw.get(k));
        Event.Builder b = Event.builder(text.apply("user_id"), text.apply("ip"), text.apply("method"));
        Object ts = raw.get("timestamp");
        if (ts != null) {
            String s = (String) ts;
            Instant t = null;
            if (s.equals("$now")) {
                t = now;
            }
            if (t == null) {
                b.timestamp(s);
            } else if (nativeTime) {
                b.timestamp(OffsetDateTime.ofInstant(t, ZoneOffset.ofHours(3)));
            } else {
                b.timestamp(clientTime(t));
            }
        }
        b.envelope(text.apply("envelope"));
        Object custom = raw.get("custom");
        if (custom != null) {
            b.custom(map(native_(custom)));
        }
        return b.build();
    }

    /** A parsed fixture value as the client takes it. */
    static Object native_(Object v) {
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            m.forEach((k, x) -> out.put((String) k, native_(x)));
            return out;
        }
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            l.forEach(x -> out.add(native_(x)));
            return out;
        }
        if (v instanceof BigDecimal d) {
            if (d.scale() != 0) {
                return d.doubleValue();
            }
            try {
                return d.longValueExact();
            } catch (ArithmeticException e) {
                return d.toBigIntegerExact();
            }
        }
        return v;
    }

    /** A response case's exact answer body. */
    static String answerBody(Map<String, Object> c) {
        if (!c.containsKey("raw_body")) {
            return TestJson.write(c.get("body"));
        }
        String s = (String) c.get("raw_body");
        if (c.containsKey("body_bytes")) {
            int want = integer(c.get("body_bytes"));
            if (s.indexOf("$pad") < 0 || s.indexOf("$pad") != s.lastIndexOf("$pad")) {
                fail(c.get("name") + ": body_bytes needs exactly one $pad");
            }
            int n = want - (s.getBytes(StandardCharsets.UTF_8).length - "$pad".length());
            if (n < 0) {
                fail(c.get("name") + ": body_bytes is shorter than the raw body");
            }
            s = s.replace("$pad", "x".repeat(n));
        }
        return s;
    }

    /** The base path a response case's client is built with: its path minus /v1/<route>. */
    static String prefix(Map<String, Object> c) {
        String route = "/v1/" + c.get("route");
        String path = (String) c.get("path");
        if (path == null) {
            return "";
        }
        if (!path.endsWith(route)) {
            fail(c.get("name") + ": path " + path + " does not end in " + route);
        }
        return path.substring(0, path.length() - route.length());
    }

    // ------------------------------------------------------------------
    // Outcomes
    // ------------------------------------------------------------------

    /** A fixture string expectation: absent (not fixed), null (empty) or a value ($uuidv7 any UUIDv7). */
    private static void str(List<String> errs, Map<String, Object> x, String key, String name, String got) {
        if (!x.containsKey(key)) {
            return;
        }
        Object w = x.get(key);
        if (w == null) {
            if (got != null) {
                errs.add(name + " = " + got + ", want null");
            }
        } else if ("$uuidv7".equals(w)) {
            if (got == null || !UUIDV7.matcher(got).matches()) {
                errs.add(name + " = " + got + ", want a UUIDv7");
            }
        } else if (!w.equals(got)) {
            errs.add(name + " = " + got + ", want " + w);
        }
    }

    /** Compares a check outcome (a result, or the exception thrown) with the expectation's result or raises. */
    static List<String> checkOutcome(Map<String, Object> exp, CheckResult res, Throwable err) {
        List<String> errs = new ArrayList<>();
        if (exp.get("result") != null) {
            if (err != null) {
                return List.of("check threw " + err + ", want a result");
            }
            Map<String, Object> r = map(exp.get("result"));
            str(errs, r, "action", "action()", res.action());
            if (r.containsKey("is_block") && !r.get("is_block").equals(res.isBlock())) {
                errs.add("isBlock() = " + res.isBlock() + ", want " + r.get("is_block"));
            }
            str(errs, r, "check_id", "checkId()", res.checkId());
            str(errs, r, "envelope_error", "envelopeError()", res.envelopeError());
            if (r.containsKey("processing_time_us")) {
                Object w = r.get("processing_time_us");
                Long g = res.processingTimeUs();
                if (w == null ? g != null : g == null || ((BigDecimal) w).compareTo(BigDecimal.valueOf(g)) != 0) {
                    errs.add("processingTimeUs() = " + g + ", want " + w);
                }
            }
            str(errs, r, "request_id", "requestId()", res.requestId());
            if (r.containsKey("failed_open") && !r.get("failed_open").equals(res.failedOpen())) {
                errs.add("failedOpen() = " + res.failedOpen() + ", want " + r.get("failed_open"));
            }
            return errs;
        }
        if (exp.get("raises") != null) {
            Map<String, Object> x = map(exp.get("raises"));
            if (!"ServerError".equals(x.get("class"))) {
                return List.of("unknown error class " + x.get("class") + " in the fixture");
            }
            if (!(err instanceof ServerException se)) {
                return List.of("check = (" + res + ", " + err + "), want a ServerException");
            }
            if (se instanceof MalformedResponseException) {
                errs.add("a MalformedResponseException, want a plain ServerException");
            }
            if (x.containsKey("status") && integer(x.get("status")) != se.statusCode()) {
                errs.add("statusCode() = " + se.statusCode() + ", want " + x.get("status"));
            }
            if (x.containsKey("code")) {
                Object w = x.get("code");
                if (!(w == null ? "" : w).equals(se.code())) {
                    errs.add("code() = " + se.code() + ", want " + w);
                }
            }
            for (Object sub : list(x.get("message_contains"))) {
                if (!se.getMessage().contains((String) sub) || !se.serverMessage().contains((String) sub)) {
                    errs.add("serverMessage() " + se.serverMessage() + " / getMessage() " + se.getMessage() + " lacks " + sub);
                }
            }
            if (x.containsKey("hint")) {
                boolean want = (Boolean) x.get("hint");
                boolean has = Constants.BASE_URL_HINT.equals(se.hint()) && se.getMessage().endsWith("; " + Constants.BASE_URL_HINT);
                if (want != has || (!want && se.hint() != null)) {
                    errs.add("hint() = " + se.hint() + " in " + se.getMessage() + ", want the hint " + want);
                }
            }
            if (x.containsKey("details")) {
                List<Object> want = list(x.get("details"));
                List<Detail> got = se.details();
                if (want.size() != got.size()) {
                    errs.add("details() = " + got + ", want " + want);
                } else {
                    for (int i = 0; i < want.size(); i++) {
                        Map<String, Object> d = map(want.get(i));
                        Detail g = got.get(i);
                        if (!d.get("field").equals(g.field()) || !d.get("issue").equals(g.issue())
                                || (d.containsKey("message") && !java.util.Objects.equals(d.get("message"), g.message()))) {
                            errs.add("details()[" + i + "] = " + g + ", want " + d);
                        }
                    }
                }
            }
            str(errs, x, "request_id", "requestId()", se.requestId());
            return errs;
        }
        return List.of("the fixture expects neither a result nor an error for a check");
    }

    /**
     * check_failed_open_total after {@code calls} checks, as it follows from the
     * fixture's expect: each call whose result is failed_open counts one, and a
     * raised error counts none.
     */
    static List<String> failedOpenOutcome(Map<String, Object> exp, Metrics m, int calls) {
        Object r = exp.get("result");
        long want = r != null && Boolean.TRUE.equals(map(r).get("failed_open")) ? calls : 0;
        long got = m.get("check_failed_open_total");
        return got == want ? List.of()
                : List.of("check_failed_open_total = " + got + ", want " + want + " (" + m.snapshot() + ")");
    }

    /**
     * log_dropped_total after {@code calls} logs and close, as it follows from the
     * fixture's expect: dropped is {@code calls} drops under reason and none under
     * another; sent is no drop under any reason, since every queued event has
     * ended by then. The caller proves the send itself by what the stub received.
     */
    static List<String> logOutcome(Map<String, Object> exp, Metrics m, int calls) {
        Object log = exp.get("log");
        long drops = dropped(m);
        if ("sent".equals(log)) {
            return drops == 0 ? List.of() : List.of(drops + " drops, want the event sent (" + m.snapshot() + ")");
        }
        if ("dropped".equals(log)) {
            long got = m.get("log_dropped_total", Map.of("reason", (String) exp.get("reason")));
            return got == calls && drops == calls ? List.of() : List.of("log_dropped_total{reason=" + exp.get("reason") + "} = "
                    + got + ", want " + calls + ", and no other drop (" + m.snapshot() + ")");
        }
        return List.of("unknown log outcome " + log + " in the fixture");
    }

    static List<String> warnOutcome(Object want, int first, int last) {
        if (want == null) {
            return List.of();
        }
        switch ((String) want) {
            case "none":
                return last == 0 ? List.of() : List.of(last + " WARN lines, want none");
            case "once":
                return first == 1 && last == 1 ? List.of()
                        : List.of(first + " WARN lines after the first call and " + last + " after the last, want exactly one");
            case "yes":
                return last >= 1 ? List.of() : List.of("no WARN line, want one");
            default:
                return List.of("unknown warn expectation " + want);
        }
    }

    static final List<String> DROP_REASONS = List.of("queue_full", "closed", "retry_exhausted", "rejected", "invalid_event");

    /** The log events dropped, under any reason. */
    static long dropped(Metrics m) {
        long n = 0;
        for (String r : DROP_REASONS) {
            n += m.get("log_dropped_total", Map.of("reason", r));
        }
        return n;
    }

    /** Polls until the condition holds or the timeout passes. */
    static boolean waitFor(Duration timeout, java.util.function.BooleanSupplier p) {
        long end = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < end) {
            if (p.getAsBoolean()) {
                return true;
            }
            try {
                Thread.sleep(2);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return p.getAsBoolean();
            }
        }
        return p.getAsBoolean();
    }

    /** A valid event with an envelope and a custom object. */
    static Event sampleEvent() {
        return Event.builder("u_123", "203.0.113.42", "login")
                .envelope("sgo1.opaque-test-envelope")
                .custom(Map.of("plan", "pro"))
                .build();
    }
}
