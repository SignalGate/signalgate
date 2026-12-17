package ai.signalgate.oss;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

/** The data plane's wire: the request body and the two kinds of answer. */
final class Wire {
    private Wire() {}

    static final String NOT_UNICODE = "the event holds text that is not valid Unicode (a lone surrogate)";

    /** The first and last instants RFC 3339 can write (years 1 to 9999). */
    private static final Instant MIN_TIME = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant MAX_TIME = Instant.parse("9999-12-31T23:59:59.999999999Z");

    /** The request body of one event, and whether its envelope was replaced for its length. */
    record Encoded(byte[] body, boolean envelopeReplaced) {}

    /**
     * Validates {@code event} and encodes it once, on the caller's thread, into
     * the bytes every attempt sends. A missing timestamp is {@code now}. An
     * envelope longer than {@link Constants#MAX_ENVELOPE_BYTES} as the body
     * carries it is replaced by {@link Constants#OVERSIZED_ENVELOPE}; text that
     * is not valid Unicode is refused whatever its length. The custom map is
     * read only here, so a later change to it cannot reach the log thread. Any
     * failure is a {@link ConfigException} whose message names the member,
     * never its value.
     */
    static Encoded encode(Event event, Instant now) {
        if (event == null) {
            throw new ConfigException("the event must be an " + Event.class.getName() + ", got null");
        }
        StringBuilder out = new StringBuilder(256);
        try {
            out.append('{');
            member(out, "user_id", required("user_id", event.userId()));
            out.append(',');
            member(out, "ip", required("ip", event.ip()));
            out.append(',');
            member(out, "method", required("method", event.method()));
            out.append(',');
            member(out, "timestamp", timestamp(event.timestamp(), now));
            boolean replaced = false;
            String envelope = event.envelope();
            if (envelope != null && !envelope.isEmpty()) {
                out.append(",\"envelope\":");
                int mark = out.length();
                int size = Json.quote(out, envelope);
                if (size > Constants.MAX_ENVELOPE_BYTES) {
                    out.setLength(mark);
                    Json.quote(out, Constants.OVERSIZED_ENVELOPE);
                    replaced = true;
                }
            }
            Map<String, ?> custom = event.custom();
            if (custom != null) {
                out.append(",\"custom\":");
                new CustomWriter(out).value(custom, 0);
            }
            out.append('}');
            return new Encoded(out.toString().getBytes(StandardCharsets.UTF_8), replaced);
        } catch (Json.NotUnicode e) {
            throw new ConfigException(NOT_UNICODE);
        }
    }

    private static String required(String name, String value) {
        if (value == null || value.isEmpty()) {
            throw new ConfigException("event." + name + " is required");
        }
        return value;
    }

    private static void member(StringBuilder out, String name, String value) throws Json.NotUnicode {
        out.append('"').append(name).append("\":");
        Json.quote(out, value);
    }

    private static String timestamp(Object ts, Instant now) {
        if (ts == null) {
            return formatTime(now);
        }
        if (ts instanceof String) {
            String s = (String) ts;
            if (s.isEmpty()) {
                throw new ConfigException("event.timestamp is empty; leave it null for now");
            }
            return s;
        }
        Instant i;
        if (ts instanceof Instant) {
            i = (Instant) ts;
        } else if (ts instanceof OffsetDateTime) {
            i = ((OffsetDateTime) ts).toInstant();
        } else if (ts instanceof ZonedDateTime) {
            i = ((ZonedDateTime) ts).toInstant();
        } else {
            throw new ConfigException("event.timestamp must be an Instant, an OffsetDateTime, a ZonedDateTime, an RFC 3339 "
                    + "string or null, got " + ts.getClass().getName());
        }
        return formatTime(i);
    }

    /** UTC RFC 3339 with exactly three fractional digits and {@code Z}; refused outside the years 1 to 9999. */
    static String formatTime(Instant i) {
        if (i.isBefore(MIN_TIME) || i.isAfter(MAX_TIME)) {
            throw new ConfigException("event.timestamp is outside the years 1 to 9999 in UTC");
        }
        LocalDateTime t = LocalDateTime.ofInstant(i, ZoneOffset.UTC);
        StringBuilder b = new StringBuilder(24);
        pad(b, t.getYear(), 4).append('-');
        pad(b, t.getMonthValue(), 2).append('-');
        pad(b, t.getDayOfMonth(), 2).append('T');
        pad(b, t.getHour(), 2).append(':');
        pad(b, t.getMinute(), 2).append(':');
        pad(b, t.getSecond(), 2).append('.');
        pad(b, t.getNano() / 1_000_000, 3).append('Z');
        return b.toString();
    }

    private static StringBuilder pad(StringBuilder b, int v, int width) {
        String s = Integer.toString(v);
        for (int i = s.length(); i < width; i++) {
            b.append('0');
        }
        return b.append(s);
    }

    /** Writes the custom object: the JSON values of the JDK, refusing anything else by its type, never its value. */
    private static final class CustomWriter {
        private final StringBuilder out;
        private final IdentityHashMap<Object, Boolean> open = new IdentityHashMap<>();

        CustomWriter(StringBuilder out) {
            this.out = out;
        }

        void value(Object v, int depth) throws Json.NotUnicode {
            if (depth > Json.MAX_DEPTH) {
                throw new ConfigException("event.custom is nested too deeply to be sent as JSON");
            }
            if (v == null) {
                out.append("null");
            } else if (v instanceof String) {
                Json.quote(out, (String) v);
            } else if (v instanceof Boolean) {
                out.append(((Boolean) v).booleanValue() ? "true" : "false");
            } else if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte
                    || v instanceof BigInteger) {
                out.append(v.toString());
            } else if (v instanceof BigDecimal) {
                out.append(v.toString());
            } else if (v instanceof Double) {
                double d = (Double) v;
                if (!Double.isFinite(d)) {
                    throw new ConfigException("event.custom holds a non-finite Double (NaN or an infinity), which JSON cannot hold");
                }
                out.append(Double.toString(d));
            } else if (v instanceof Float) {
                float f = (Float) v;
                if (!Float.isFinite(f)) {
                    throw new ConfigException("event.custom holds a non-finite Float (NaN or an infinity), which JSON cannot hold");
                }
                out.append(Float.toString(f));
            } else if (v instanceof Map) {
                object((Map<?, ?>) v, depth);
            } else if (v instanceof List) {
                list((List<?>) v, depth);
            } else {
                throw new ConfigException("event.custom holds a value of type " + v.getClass().getName()
                        + ", which is not JSON (a string, a boolean, a JDK number, a list, a map with string keys or null)");
            }
        }

        private void enter(Object container) {
            if (open.put(container, Boolean.TRUE) != null) {
                throw new ConfigException("event.custom holds a cycle (a map or list that holds itself)");
            }
        }

        private void object(Map<?, ?> m, int depth) throws Json.NotUnicode {
            enter(m);
            List<Map.Entry<?, ?>> entries;
            try {
                entries = new ArrayList<>(m.entrySet());
            } catch (RuntimeException e) {
                throw new ConfigException("event.custom cannot be read: reading it raised " + e.getClass().getName());
            }
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : entries) {
                Object k;
                Object v;
                try {
                    k = e.getKey();
                    v = e.getValue();
                } catch (RuntimeException x) {
                    throw new ConfigException("event.custom cannot be read: reading it raised " + x.getClass().getName());
                }
                if (!(k instanceof String)) {
                    throw new ConfigException("event.custom has a " + (k == null ? "null" : k.getClass().getName())
                            + " key; every key of a JSON object is a string");
                }
                if (!first) {
                    out.append(',');
                }
                first = false;
                Json.quote(out, (String) k);
                out.append(':');
                value(v, depth + 1);
            }
            out.append('}');
            open.remove(m);
        }

        private void list(List<?> l, int depth) throws Json.NotUnicode {
            enter(l);
            List<?> items;
            try {
                items = new ArrayList<>(l);
            } catch (RuntimeException e) {
                throw new ConfigException("event.custom cannot be read: reading it raised " + e.getClass().getName());
            }
            out.append('[');
            for (int i = 0; i < items.size(); i++) {
                if (i > 0) {
                    out.append(',');
                }
                value(items.get(i), depth + 1);
            }
            out.append(']');
            open.remove(l);
        }
    }

    // ------------------------------------------------------------------
    // Answers
    // ------------------------------------------------------------------

    /**
     * Reads a 2xx check answer: {@code {"data": {"check_id", "action",
     * "processing_time_us"?, "envelope_error"?}}} with unknown members ignored.
     * Null (malformed) when it is not one JSON object, has no data object,
     * lacks a string action or check_id, or was longer than the cap.
     */
    static CheckResult parseVerdict(HttpResponse resp) {
        if (resp.truncated() || resp.bodyBytes() == null) {
            return null;
        }
        Object top;
        try {
            top = Json.decode(resp.bodyBytes());
        } catch (Json.Malformed e) {
            return null;
        }
        if (!(top instanceof Map)) {
            return null;
        }
        Object data = ((Map<?, ?>) top).get("data");
        if (!(data instanceof Map)) {
            return null;
        }
        Map<?, ?> d = (Map<?, ?>) data;
        Object action = d.get("action");
        Object checkId = d.get("check_id");
        if (!(action instanceof String) || !(checkId instanceof String)) {
            return null;
        }
        Object ptu = d.get("processing_time_us");
        Long processing = ptu instanceof Json.Num ? ((Json.Num) ptu).asLong() : null;
        Object env = d.get("envelope_error");
        String envelopeError = env instanceof String && !((String) env).isEmpty() ? (String) env : null;
        return new CheckResult((String) checkId, (String) action, envelopeError, processing, resp.header("X-Request-Id"), false);
    }

    /** The typed members of a SignalGate Open Source error answer, or null when the body is not one. */
    private record ErrorBody(String code, String message, String requestId, List<Detail> details) {}

    private static ErrorBody errorBody(byte[] body) {
        Object top;
        try {
            top = Json.decode(body);
        } catch (Json.Malformed e) {
            return null;
        }
        if (!(top instanceof Map)) {
            return null;
        }
        Object err = ((Map<?, ?>) top).get("error");
        if (!(err instanceof Map)) {
            return null;
        }
        Map<?, ?> e = (Map<?, ?>) err;
        String code = text(e.get("code"));
        String message = text(e.get("message"));
        String requestId = text(e.get("request_id"));
        if (code == null || message == null || requestId == null) {
            return null;
        }
        List<Detail> details = new ArrayList<>();
        Object raw = e.get("details");
        if (raw != null) {
            if (!(raw instanceof List)) {
                return null;
            }
            for (Object item : (List<?>) raw) {
                if (item == null) {
                    details.add(new Detail("", "", null)); // a null entry is an empty detail
                    continue;
                }
                if (!(item instanceof Map)) {
                    return null;
                }
                Map<?, ?> m = (Map<?, ?>) item;
                String field = text(m.get("field"));
                String issue = text(m.get("issue"));
                Object msg = m.get("message");
                if (field == null || issue == null || (msg != null && !(msg instanceof String))) {
                    return null;
                }
                details.add(new Detail(field, issue, (String) msg));
            }
        }
        return new ErrorBody(code, message, requestId, details);
    }

    /** A string member: null is {@code ""}, another type is no string (null). */
    private static String text(Object v) {
        if (v == null) {
            return "";
        }
        return v instanceof String ? (String) v : null;
    }

    /**
     * The {@link ServerException} of a non-2xx answer. A 3xx is
     * {@code REDIRECT_REFUSED}. A body that is not a SignalGate Open Source error
     * (another kind of server, an unreadable body or one over the cap) gives an
     * empty code. A 401, a 404 and a 3xx carry the base URL hint.
     */
    static ServerException serverError(HttpResponse resp) {
        int status = resp.statusCode();
        String code = "";
        String message = "";
        String requestId = resp.header("X-Request-Id");
        List<Detail> details = List.of();
        if (status >= 300 && status < 400) {
            code = "REDIRECT_REFUSED";
            message = "the server answered " + status + ", a redirect, which this client never follows "
                    + "(the API key is not sent to another URL)";
        } else if (resp.bodyError() == null && !resp.truncated() && resp.bodyBytes() != null) {
            ErrorBody b = errorBody(resp.bodyBytes());
            if (b != null) {
                code = b.code();
                message = b.message();
                details = b.details();
                if (!b.requestId().isEmpty()) {
                    requestId = b.requestId();
                }
            }
        }
        String hint = status == 401 || status == 404 || (status >= 300 && status < 400) ? Constants.BASE_URL_HINT : null;
        return new ServerException(status, code, message, requestId, details, hint);
    }
}
