package ai.signalgate.oss;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * The tests' own JSON, apart from the client's: a strict reader (duplicate
 * members and data after the value refused, every number a
 * {@link BigDecimal}), a writer, and the comparison of the fixtures: members in
 * any order, strings exactly, numbers as the same double.
 */
final class TestJson {
    private TestJson() {}

    static Object parse(byte[] b) {
        return parse(new String(b, StandardCharsets.UTF_8));
    }

    static Object parse(String s) {
        Reader r = new Reader(s);
        r.space();
        Object v = r.value();
        r.space();
        if (r.pos != s.length()) {
            throw new IllegalArgumentException("data after the value at " + r.pos);
        }
        return v;
    }

    private static final class Reader {
        final String s;
        int pos;

        Reader(String s) {
            this.s = s;
        }

        void space() {
            while (pos < s.length() && " \t\r\n".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
        }

        Object value() {
            char c = s.charAt(pos);
            if (c == '{') {
                pos++;
                Map<String, Object> m = new LinkedHashMap<>();
                space();
                if (s.charAt(pos) == '}') {
                    pos++;
                    return m;
                }
                while (true) {
                    space();
                    String k = string();
                    space();
                    expect(':');
                    space();
                    if (m.containsKey(k)) {
                        throw new IllegalArgumentException("duplicate member " + k);
                    }
                    m.put(k, value());
                    space();
                    if (s.charAt(pos) == ',') {
                        pos++;
                        continue;
                    }
                    expect('}');
                    return m;
                }
            }
            if (c == '[') {
                pos++;
                List<Object> l = new ArrayList<>();
                space();
                if (s.charAt(pos) == ']') {
                    pos++;
                    return l;
                }
                while (true) {
                    space();
                    l.add(value());
                    space();
                    if (s.charAt(pos) == ',') {
                        pos++;
                        continue;
                    }
                    expect(']');
                    return l;
                }
            }
            if (c == '"') {
                return string();
            }
            if (s.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            if (s.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            int start = pos;
            while (pos < s.length() && "+-0123456789.eE".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
            if (start == pos) {
                throw new IllegalArgumentException("unexpected character at " + pos);
            }
            return new BigDecimal(s.substring(start, pos));
        }

        void expect(char c) {
            if (pos >= s.length() || s.charAt(pos) != c) {
                throw new IllegalArgumentException("expected " + c + " at " + pos);
            }
            pos++;
        }

        String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return b.toString();
                }
                if (c != '\\') {
                    if (c < 0x20) {
                        throw new IllegalArgumentException("a raw control character in a string");
                    }
                    b.append(c);
                    continue;
                }
                char e = s.charAt(pos++);
                switch (e) {
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'u' -> {
                        b.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                        pos += 4;
                    }
                    default -> b.append(e);
                }
            }
        }
    }

    /** The first difference between two parsed values, or null. */
    static String diff(String path, Object want, Object got) {
        if (want instanceof Map<?, ?> w) {
            if (!(got instanceof Map<?, ?> g)) {
                return path + ": want an object, got " + got;
            }
            TreeSet<String> keys = new TreeSet<>();
            w.keySet().forEach(k -> keys.add((String) k));
            g.keySet().forEach(k -> keys.add((String) k));
            for (String k : keys) {
                if (!w.containsKey(k)) {
                    return path + "." + k + ": unexpected member";
                }
                if (!g.containsKey(k)) {
                    return path + "." + k + ": missing member";
                }
                String d = diff(path + "." + k, w.get(k), g.get(k));
                if (d != null) {
                    return d;
                }
            }
            return null;
        }
        if (want instanceof List<?> w) {
            if (!(got instanceof List<?> g) || g.size() != w.size()) {
                return path + ": want an array of " + w.size() + ", got " + got;
            }
            for (int i = 0; i < w.size(); i++) {
                String d = diff(path + "[" + i + "]", w.get(i), g.get(i));
                if (d != null) {
                    return d;
                }
            }
            return null;
        }
        if (want instanceof BigDecimal w) {
            if (!(got instanceof BigDecimal g) || w.doubleValue() != g.doubleValue()) {
                return path + ": want the number " + w + ", got " + got;
            }
            return null;
        }
        if (want == null ? got != null : !want.equals(got)) {
            return path + ": want " + abbreviate(want) + ", got " + abbreviate(got);
        }
        return null;
    }

    private static String abbreviate(Object o) {
        String s = String.valueOf(o);
        return s.length() > 80 ? s.substring(0, 80) + "... (" + s.length() + " characters)" : s;
    }

    /** Writes a value of maps, lists, strings, numbers, booleans and null. */
    static String write(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v);
        return b.toString();
    }

    private static void write(StringBuilder b, Object v) {
        if (v == null) {
            b.append("null");
        } else if (v instanceof String s) {
            b.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '"' || c == '\\') {
                    b.append('\\').append(c);
                } else if (c < 0x20) {
                    b.append(String.format("\\u%04x", (int) c));
                } else {
                    b.append(c);
                }
            }
            b.append('"');
        } else if (v instanceof Map<?, ?> m) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) {
                    b.append(',');
                }
                first = false;
                write(b, e.getKey());
                b.append(':');
                write(b, e.getValue());
            }
            b.append('}');
        } else if (v instanceof List<?> l) {
            b.append('[');
            for (int i = 0; i < l.size(); i++) {
                if (i > 0) {
                    b.append(',');
                }
                write(b, l.get(i));
            }
            b.append(']');
        } else if (v instanceof BigDecimal d) {
            b.append(d.toString());
        } else {
            b.append(v);
        }
    }
}
