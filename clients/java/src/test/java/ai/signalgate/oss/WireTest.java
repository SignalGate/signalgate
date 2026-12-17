package ai.signalgate.oss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/** The request body and the reading of answers. */
class WireTest {
    private static final Instant NOW = Instant.parse("2026-01-02T03:04:05.678912Z");

    private static String body(Event e) {
        return new String(Wire.encode(e, NOW).body(), StandardCharsets.UTF_8);
    }

    private static Event.Builder base() {
        return Event.builder("u_1", "203.0.113.42", "login");
    }

    private static String customBody(Map<String, ?> custom) {
        String b = body(base().custom(custom).build());
        return b.substring(b.indexOf(",\"custom\":") + ",\"custom\":".length(), b.length() - 1);
    }

    @Test
    void theBodyIsCompactInTheMemberOrder() {
        assertEquals("{\"user_id\":\"u_1\",\"ip\":\"203.0.113.42\",\"method\":\"login\",\"timestamp\":\"2026-01-02T03:04:05.678Z\","
                + "\"envelope\":\"sgo1.x\",\"custom\":{\"a\":1}}", body(base().envelope("sgo1.x").custom(Map.of("a", 1)).build()));
        assertEquals("{\"user_id\":\"u_1\",\"ip\":\"203.0.113.42\",\"method\":\"login\",\"timestamp\":\"2026-01-02T03:04:05.678Z\"}",
                body(base().envelope("").build()));
    }

    /** UTF-8 as written, no HTML escaping, the short escapes, U+2028 raw, other control characters as six bytes. */
    @Test
    void textIsSentAsUtf8WithoutHtmlEscapes() {
        String b = body(base().userId("é ✓ <&> / 'q' \u2028 \u2029 \u007f 😀").build());
        assertTrue(b.contains("\"user_id\":\"é ✓ <&> / 'q' \u2028 \u2029 \u007f 😀\""), b);
        assertTrue(body(base().userId("a\"b\\c\b\f\n\r\t\u0000\u001f").build())
                .contains("\"user_id\":\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0000\\u001f\""));
        assertArrayEquals("é".getBytes(StandardCharsets.UTF_8),
                Arrays.copyOfRange(Wire.encode(base().userId("é").build(), NOW).body(), 12, 14));
    }

    private static void assertArrayEquals(byte[] want, byte[] got) {
        assertTrue(Arrays.equals(want, got), Arrays.toString(got));
    }

    @Test
    void theRequiredMembersAreRequired() {
        for (Event e : new Event[] {base().userId(null).build(), base().userId("").build(), base().ip(null).build(),
                base().ip("").build(), base().method(null).build(), base().method("").build()}) {
            ConfigException x = assertThrows(ConfigException.class, () -> Wire.encode(e, NOW));
            assertTrue(x.getMessage().endsWith(" is required"), x.getMessage());
        }
        assertThrows(ConfigException.class, () -> Wire.encode(null, NOW));
    }

    /** A lone surrogate has no UTF-8 form: refused in every member, an envelope of any length included. */
    @Test
    void textThatIsNotUnicodeIsRefused() {
        String lone = "a\ud800b";
        List<Event> bad = List.of(base().userId(lone).build(), base().ip("\udc00").build(), base().method(lone).build(),
                base().envelope(lone).build(), base().envelope("sgo1." + "A".repeat(60000) + "\ud800").build(),
                base().custom(Map.of("k", lone)).build(), base().custom(Map.of(lone, 1)).build(), base().timestamp("\ud800").build(),
                base().envelope("\ud83d").build());
        for (Event e : bad) {
            assertEquals(Wire.NOT_UNICODE, assertThrows(ConfigException.class, () -> Wire.encode(e, NOW)).getMessage());
        }
        assertTrue(body(base().userId("😀").build()).contains("😀"));
    }

    @Test
    void theTimestampForms() {
        assertTrue(body(base().build()).contains("\"timestamp\":\"2026-01-02T03:04:05.678Z\""));
        assertTrue(body(base().timestamp(Instant.parse("2026-05-06T07:08:09.123999999Z")).build())
                .contains("\"timestamp\":\"2026-05-06T07:08:09.123Z\""));
        assertTrue(body(base().timestamp(OffsetDateTime.of(2026, 5, 6, 10, 8, 9, 5_000_000, ZoneOffset.ofHours(3))).build())
                .contains("\"timestamp\":\"2026-05-06T07:08:09.005Z\""));
        assertTrue(body(base().timestamp(ZonedDateTime.of(2026, 1, 1, 0, 30, 0, 0, ZoneId.of("Asia/Kolkata"))).build())
                .contains("\"timestamp\":\"2025-12-31T19:00:00.000Z\""));
        assertTrue(body(base().timestamp(Instant.parse("0001-01-01T00:00:00Z")).build()).contains("\"0001-01-01T00:00:00.000Z\""));
        assertTrue(body(base().timestamp("not a time, the server decides").build()).contains("\"not a time, the server decides\""));
        assertThrows(ConfigException.class, () -> Wire.encode(base().timestamp("").build(), NOW));
        for (Instant out : new Instant[] {Instant.parse("+10000-01-01T00:00:00Z"), Instant.parse("0000-12-31T23:59:59.999Z"),
                Instant.MAX, Instant.MIN}) {
            ConfigException e = assertThrows(ConfigException.class, () -> Wire.encode(base().timestamp(out).build(), NOW));
            assertTrue(e.getMessage().contains("years 1 to 9999"), e.getMessage());
        }
        assertEquals("2026-01-02T03:04:05.678Z", Wire.formatTime(NOW));
    }

    @Test
    void customKeepsEveryDigitAndTheExactValue() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("big", new BigInteger("9007199254740993"));
        m.put("long", Long.MIN_VALUE);
        m.put("int", 7);
        m.put("short", (short) -3);
        m.put("byte", (byte) 9);
        m.put("dec", new BigDecimal("123456789012345678901234567890.000000000000000000001"));
        m.put("sci", new BigDecimal("1E+400"));
        m.put("t", true);
        m.put("f", false);
        m.put("n", null);
        m.put("s", "x");
        m.put("l", List.of(1, "a", List.of()));
        m.put("m", Map.of());
        assertEquals("{\"big\":9007199254740993,\"long\":-9223372036854775808,\"int\":7,\"short\":-3,\"byte\":9,"
                + "\"dec\":123456789012345678901234567890.000000000000000000001,\"sci\":1E+400,\"t\":true,\"f\":false,\"n\":null,"
                + "\"s\":\"x\",\"l\":[1,\"a\",[]],\"m\":{}}", customBody(m));
        assertEquals("{}", customBody(new HashMap<>()));
    }

    /**
     * A Double or a Float is written as Double.toString or Float.toString
     * writes it: a JSON number that reads back as the same value, a Float as
     * itself, never its widened double. Only JDK 19 and later write the
     * shortest form, so the text itself is not compared.
     */
    @Test
    void floatsReadBackAsTheSameValue() {
        Object[] cases = {
            0.1, 0.5, 1.0, -2.5, 100.0, 1e21, 1e20, 1e-7, 1e-6, 123456.789, 0.3333333333333333, 5e-324, Double.MAX_VALUE,
            2.0E-3, 1.0E23, 2.82879384806159E17, 9007199254740993.0, 0.0, -0.0, Math.pow(2, -1022),
            0.1f, 1.1f, 3.4028235e38f, 1e-45f, 16777217f, -0.0f,
        };
        for (Object c : cases) {
            String body = customBody(Map.of("v", c));
            String text = body.substring("{\"v\":".length(), body.length() - 1);
            assertTrue(TestJson.parse(body) instanceof Map, body);
            if (c instanceof Double d) {
                assertEquals(Double.doubleToRawLongBits(d), Double.doubleToRawLongBits(Double.parseDouble(text)), text);
            } else {
                assertEquals(Float.floatToRawIntBits((Float) c), Float.floatToRawIntBits(Float.parseFloat(text)), text);
            }
        }
    }

    @Test
    void valuesJsonCannotHoldAreRefusedByTheirType() {
        Map<String, Object> cyclic = new HashMap<>();
        cyclic.put("self", cyclic);
        List<Object> cyclicList = new ArrayList<>();
        cyclicList.add(cyclicList);
        Map<String, Object> deep = new HashMap<>();
        Map<String, Object> cur = deep;
        for (int i = 0; i < 600; i++) {
            Map<String, Object> next = new HashMap<>();
            cur.put("d", next);
            cur = next;
        }
        Map<Object, Object> intKey = new HashMap<>();
        intKey.put(1, "x");
        Map<String, Object> nullKey = new HashMap<>();
        nullKey.put(null, "x");
        List<Object[]> bad = List.of(
                new Object[] {Map.of("v", Double.NaN), "non-finite"},
                new Object[] {Map.of("v", Double.POSITIVE_INFINITY), "non-finite"},
                new Object[] {Map.of("v", Float.NEGATIVE_INFINITY), "non-finite"},
                new Object[] {Map.of("v", Set.of(1)), "java.util"},
                new Object[] {Map.of("v", new byte[] {1}), "[B"},
                new Object[] {Map.of("v", new java.util.concurrent.atomic.AtomicLong(1)), "AtomicLong"},
                new Object[] {Map.of("v", 'c'), "java.lang.Character"},
                new Object[] {Map.of("v", Thread.State.NEW), "Thread$State"},
                new Object[] {Map.of("v", new Object()), "java.lang.Object"},
                new Object[] {cyclic, "cycle"},
                new Object[] {Map.of("l", cyclicList), "cycle"},
                new Object[] {deep, "nested too deeply"},
                new Object[] {intKey, "java.lang.Integer key"},
                new Object[] {nullKey, "null key"});
        for (Object[] c : bad) {
            @SuppressWarnings("unchecked")
            Map<String, ?> m = (Map<String, ?>) c[0];
            ConfigException e = assertThrows(ConfigException.class, () -> Wire.encode(base().custom(m).build(), NOW));
            assertTrue(e.getMessage().contains((String) c[1]), e.getMessage());
            assertTrue(e.getMessage().startsWith("event.custom"), e.getMessage());
        }
    }

    /** A map whose reading throws is a ConfigError naming the exception's type only. */
    @Test
    void aMapThatThrowsIsRefused() {
        Map<String, Object> throwing = new AbstractMap<>() {
            @Override
            public Set<Map.Entry<String, Object>> entrySet() {
                throw new IllegalStateException("the secret value");
            }
        };
        ConfigException e = assertThrows(ConfigException.class, () -> Wire.encode(base().custom(throwing).build(), NOW));
        assertTrue(e.getMessage().contains("IllegalStateException"), e.getMessage());
        assertFalse(e.getMessage().contains("secret"));
    }

    /** The custom map is read at the call: a later change cannot reach the body. */
    @Test
    void customIsReadAtTheCall() {
        Map<String, Object> m = new HashMap<>();
        m.put("a", 1);
        Wire.Encoded enc = Wire.encode(base().custom(m).build(), NOW);
        m.put("b", 2);
        assertTrue(new String(enc.body(), StandardCharsets.UTF_8).endsWith("\"custom\":{\"a\":1}}"));
    }

    /** Only the six members are ever sent. */
    @Test
    void onlyTheSixMembersAreSent() {
        Map<?, ?> m = (Map<?, ?>) TestJson.parse(body(base().envelope("sgo1.x").custom(Map.of("k", 1)).build()));
        assertEquals(Set.of("user_id", "ip", "method", "timestamp", "envelope", "custom"), m.keySet());
    }

    /** The envelope is measured as the body carries it: escapes included, quotes excluded, in UTF-8 bytes. */
    @Test
    void theEnvelopeBoundIsMeasuredOnTheEncodedForm() {
        int max = Constants.MAX_ENVELOPE_BYTES;
        Object[][] cases = {
            {"sgo1." + "A".repeat(max - 5), false},
            {"sgo1." + "A".repeat(max - 4), true},
            {"é".repeat(max / 2), false},
            {"é".repeat(max / 2) + "A", true},
            {"✓".repeat(max / 3), false},
            {"😀".repeat(max / 4), false},
            {"😀".repeat(max / 4) + "A", true},
            {"\"".repeat(max / 2), false},
            {"\"".repeat(max / 2 + 1), true},
            {"\u0000".repeat(max / 6), false},
            {"\u0000".repeat(max / 6 + 1), true},
            {"\u2028".repeat(max / 3), false},
            {"\u2028".repeat(max / 3 + 1), true},
        };
        for (Object[] c : cases) {
            String env = (String) c[0];
            Wire.Encoded enc = Wire.encode(base().envelope(env).build(), NOW);
            assertEquals(c[1], enc.envelopeReplaced(), "an envelope of " + env.length() + " characters");
            Map<?, ?> m = (Map<?, ?>) TestJson.parse(enc.body());
            assertEquals((Boolean) c[1] ? Constants.OVERSIZED_ENVELOPE : env, m.get("envelope"));
            assertTrue(enc.body().length <= Stub.SERVER_BODY_CAP, "the body stays under the server's cap");
        }
        assertEquals(max + 1, Constants.OVERSIZED_ENVELOPE.length());
        assertTrue(Constants.OVERSIZED_ENVELOPE.startsWith("sgo1.A"));
    }

    // ------------------------------------------------------------------
    // Answers
    // ------------------------------------------------------------------

    private static HttpResponse answer(int status, String body) {
        return new HttpResponse(status, Map.of("X-Request-Id", List.of("rid")), body.getBytes(StandardCharsets.UTF_8), false, null);
    }

    private static HttpResponse answer(int status, byte[] body) {
        return new HttpResponse(status, Map.of(), body, false, null);
    }

    @Test
    void aVerdictIsReadStrictly() {
        CheckResult r = Wire.parseVerdict(answer(200,
                "{\"ok\":true,\"data\":{\"check_id\":\"c\",\"action\":\"block\",\"processing_time_us\":-12,\"envelope_error\":\"E\","
                        + "\"extra\":[1,{\"x\":null}]},\"more\":1} \r\n\t"));
        assertEquals("c", r.checkId());
        assertTrue(r.isBlock());
        assertEquals(-12L, r.processingTimeUs());
        assertEquals("E", r.envelopeError());
        assertEquals("rid", r.requestId());
        assertFalse(r.failedOpen());
        // processing_time_us only as an integer in range; envelope_error only as a non-empty string.
        for (String ptu : new String[] {"12.5", "1e3", "1E3", "9223372036854775808", "\"12\"", "true", "null", "-0.0"}) {
            CheckResult x = Wire.parseVerdict(answer(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\","
                    + "\"processing_time_us\":" + ptu + ",\"envelope_error\":\"\"}}"));
            assertNull(x.processingTimeUs(), ptu);
            assertNull(x.envelopeError());
        }
        // A repeated member keeps its last value, as the other clients' decoders do.
        assertEquals("block", Wire.parseVerdict(answer(200, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"action\":\"block\"}}"))
                .action());
        assertEquals("a\u00e9\ud83d\ude00/\b", Wire.parseVerdict(answer(200,
                "{\"data\":{\"check_id\":\"c\",\"action\":\"a\\u00e9\\ud83d\\ude00\\/\\b\"}}")).action());
    }

    @Test
    void aMalformedVerdictIsNull() {
        String ok = "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}}";
        assertTrue(Wire.parseVerdict(answer(200, ok)) != null);
        for (String bad : new String[] {"", " ", "[]", "null", "\"x\"", "{}", "{\"data\":null}", "{\"data\":[]}",
                "{\"data\":{\"action\":\"allow\"}}", "{\"data\":{\"check_id\":1,\"action\":\"allow\"}}", ok + ok, ok + "x",
                "\ufeff" + ok, "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"n\":NaN}}",
                "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"n\":Infinity}}",
                "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"n\":-Infinity}}",
                "{\"data\":{\"check_id\":\"c\",\"action\":\"al\nlow\"}}", "{\"data\":{\"check_id\":\"c\",\"action\":\"\\x\"}}",
                "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",}}", "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\"}",
                "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"n\":01}}", "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"n\":1.}}",
                "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"n\":+1}}", "{'data':1}", "{\"data\":{\"check_id\":\"c\",\"action\":tru}}",
                "[".repeat(60000), "{\"a\":".repeat(600) + "1" + "}".repeat(600)}) {
            assertNull(Wire.parseVerdict(answer(200, bad)), bad.length() > 60 ? bad.substring(0, 60) : bad);
        }
        byte[] invalidUtf8 = "{\"data\":{\"check_id\":\"c\",\"action\":\"a\u0001\"}}".getBytes(StandardCharsets.UTF_8);
        invalidUtf8[invalidUtf8.length - 4] = (byte) 0xff;
        assertNull(Wire.parseVerdict(answer(200, invalidUtf8)));
        assertNull(Wire.parseVerdict(new HttpResponse(200, Map.of(), null, true, null)));
        // The deepest nesting the decoder takes is read, one level more is malformed (never a stack overflow).
        String deepOk = "{\"data\":{\"check_id\":\"c\",\"action\":\"allow\",\"x\":" + "[".repeat(Json.MAX_DEPTH - 2)
                + "]".repeat(Json.MAX_DEPTH - 2) + "}}";
        assertTrue(Wire.parseVerdict(answer(200, deepOk)) != null);
    }

    @Test
    void anErrorBodyIsTyped() {
        ServerException e = Wire.serverError(answer(400, "{\"ok\":false,\"error\":{\"code\":\"VALIDATION_FAILED\",\"message\":\"m\","
                + "\"request_id\":\"body-rid\",\"details\":[{\"field\":\"ip\",\"issue\":\"invalid\",\"message\":\"bad\"},null,"
                + "{\"field\":null,\"issue\":\"x\"}]}}"));
        assertEquals(400, e.statusCode());
        assertEquals("VALIDATION_FAILED", e.code());
        assertEquals("m", e.serverMessage());
        assertEquals("body-rid", e.requestId());
        assertEquals(List.of(new Detail("ip", "invalid", "bad"), new Detail("", "", null), new Detail("", "x", null)), e.details());
        assertNull(e.hint());
        assertEquals("[400] VALIDATION_FAILED: m", e.getMessage());
        // A member of the wrong type: not a SignalGate error, so no code, empty details and the header's id.
        for (String bad : new String[] {"{\"error\":{\"code\":1}}", "{\"error\":{\"message\":[]}}", "{\"error\":{\"request_id\":2}}",
                "{\"error\":{\"details\":{}}}", "{\"error\":{\"details\":[1]}}", "{\"error\":{\"details\":[{\"field\":1}]}}",
                "{\"error\":{\"details\":[{\"message\":2}]}}", "{\"error\":\"x\"}", "[]", "<html>", "{\"error\":{}}x"}) {
            ServerException x = Wire.serverError(answer(422, bad));
            assertEquals("", x.code(), bad);
            assertEquals("", x.serverMessage());
            assertEquals(List.of(), x.details());
            assertEquals("rid", x.requestId());
            assertEquals("[422] the answer carries no SignalGate Open Source error", x.getMessage());
        }
        ServerException nulls = Wire.serverError(answer(401, "{\"error\":{\"code\":null,\"message\":\"only\",\"request_id\":\"\"}}"));
        assertEquals("", nulls.code());
        assertEquals("rid", nulls.requestId());
        assertEquals("[401] only; " + Constants.BASE_URL_HINT, nulls.getMessage());
        ServerException redirect = Wire.serverError(answer(307, "{\"error\":{\"code\":\"X\"}}"));
        assertEquals("REDIRECT_REFUSED", redirect.code());
        assertEquals(Constants.BASE_URL_HINT, redirect.hint());
        ServerException cut = Wire.serverError(new HttpResponse(404, Map.of(), null, true, null));
        assertEquals("", cut.code());
        assertNull(cut.requestId());
        assertEquals("[404] the answer carries no SignalGate Open Source error; " + Constants.BASE_URL_HINT, cut.getMessage());
        ServerException bodyError = Wire.serverError(new HttpResponse(400, Map.of(), null, false, new NetworkException("x")));
        assertEquals("", bodyError.code());
    }

    @Test
    void theRenderedServerError() {
        assertEquals("[500] CODE: msg; hint", ServerException.render(500, "CODE", "msg", "hint"));
        assertEquals("[500] CODE", ServerException.render(500, "CODE", "", null));
        assertEquals("[500] msg", ServerException.render(500, "", "msg", null));
        assertEquals("[500] the answer carries no SignalGate Open Source error", ServerException.render(500, "", "", null));
    }

    @Test
    void anAnswerIsValidated() {
        assertThrows(IllegalArgumentException.class, () -> new HttpResponse(99, null, null, false, null));
        assertThrows(IllegalArgumentException.class, () -> new HttpResponse(1000, null, null, false, null));
        assertThrows(IllegalArgumentException.class,
                () -> new HttpResponse(200, null, new byte[Constants.MAX_ANSWER_BYTES + 1], false, null));
        assertThrows(IllegalArgumentException.class, () -> new HttpResponse(200, null, new byte[1], true, null));
        assertThrows(IllegalArgumentException.class, () -> new HttpResponse(200, null, null, false, new ConfigException("x")));
        Map<String, List<String>> h = new TreeMap<>();
        h.put("x-request-id", List.of(""));
        h.put("X-Other", List.of("a", "b"));
        HttpResponse r = new HttpResponse(200, h, new byte[] {1}, false, null);
        assertNull(r.header("X-Request-Id"), "an empty header is absent");
        assertEquals("a", r.header("x-other"));
        byte[] b = r.body();
        b[0] = 9;
        assertEquals(1, r.body()[0], "the body is a copy");
    }
}
