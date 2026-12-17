package ai.signalgate.oss;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The client's own JSON, with no third-party library: a strict decoder for the
 * server's answers and the writers the request body is made of.
 *
 * <p>The decoder takes exactly one JSON value in UTF-8: invalid UTF-8, a byte
 * order mark, NaN and Infinity, a raw control character in a string, more than
 * {@link #MAX_DEPTH} levels of nesting and any data after the value are
 * refused. An object is a {@link Map} (a repeated member keeps its last value),
 * an array a {@link List}, a number a {@link Num} (its text, so an integer is
 * told from a fraction), {@code true} and {@code false} a {@link Boolean}, and
 * {@code null} null.
 */
final class Json {
    private Json() {}

    /** The deepest nesting either side handles; deeper input is refused, never a stack overflow. */
    static final int MAX_DEPTH = 512;

    /** A JSON number, as its text. */
    record Num(String text) {
        /** The number as a long when it is an integer literal in range, else null. */
        Long asLong() {
            for (int i = 0; i < text.length(); i++) {
                char c = text.charAt(i);
                if (c == '.' || c == 'e' || c == 'E') {
                    return null;
                }
            }
            try {
                return Long.parseLong(text);
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    /** Input that is not one strict JSON value. */
    static final class Malformed extends Exception {
        private static final long serialVersionUID = 1L;

        Malformed(String message) {
            super(message, null, false, false);
        }
    }

    // ------------------------------------------------------------------
    // Decoding
    // ------------------------------------------------------------------

    static Object decode(byte[] utf8) throws Malformed {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(utf8))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new Malformed("not UTF-8");
        }
        Parser p = new Parser(text);
        p.skipSpace();
        Object v = p.value(0);
        p.skipSpace();
        if (p.pos != text.length()) {
            throw new Malformed("data after the value");
        }
        return v;
    }

    private static final class Parser {
        private final String s;
        private int pos;

        Parser(String s) {
            this.s = s;
        }

        void skipSpace() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                    return;
                }
                pos++;
            }
        }

        Object value(int depth) throws Malformed {
            if (depth > MAX_DEPTH) {
                throw new Malformed("nested too deeply");
            }
            if (pos >= s.length()) {
                throw new Malformed("unexpected end");
            }
            char c = s.charAt(pos);
            switch (c) {
                case '{':
                    return object(depth);
                case '[':
                    return array(depth);
                case '"':
                    return string();
                case 't':
                    literal("true");
                    return Boolean.TRUE;
                case 'f':
                    literal("false");
                    return Boolean.FALSE;
                case 'n':
                    literal("null");
                    return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return number();
                    }
                    throw new Malformed("unexpected character");
            }
        }

        private void literal(String word) throws Malformed {
            if (!s.startsWith(word, pos)) {
                throw new Malformed("unexpected character");
            }
            pos += word.length();
        }

        private Map<String, Object> object(int depth) throws Malformed {
            pos++;
            Map<String, Object> out = new LinkedHashMap<>();
            skipSpace();
            if (pos < s.length() && s.charAt(pos) == '}') {
                pos++;
                return out;
            }
            while (true) {
                skipSpace();
                if (pos >= s.length() || s.charAt(pos) != '"') {
                    throw new Malformed("an object member needs a string name");
                }
                String name = string();
                skipSpace();
                expect(':');
                skipSpace();
                out.put(name, value(depth + 1));
                skipSpace();
                if (pos < s.length() && s.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                expect('}');
                return out;
            }
        }

        private List<Object> array(int depth) throws Malformed {
            pos++;
            List<Object> out = new ArrayList<>();
            skipSpace();
            if (pos < s.length() && s.charAt(pos) == ']') {
                pos++;
                return out;
            }
            while (true) {
                skipSpace();
                out.add(value(depth + 1));
                skipSpace();
                if (pos < s.length() && s.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                expect(']');
                return out;
            }
        }

        private void expect(char c) throws Malformed {
            if (pos >= s.length() || s.charAt(pos) != c) {
                throw new Malformed("expected " + c);
            }
            pos++;
        }

        private String string() throws Malformed {
            pos++;
            StringBuilder b = new StringBuilder();
            while (true) {
                if (pos >= s.length()) {
                    throw new Malformed("unterminated string");
                }
                char c = s.charAt(pos++);
                if (c == '"') {
                    return b.toString();
                }
                if (c < 0x20) {
                    throw new Malformed("a control character in a string");
                }
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                if (pos >= s.length()) {
                    throw new Malformed("unterminated string");
                }
                char e = s.charAt(pos++);
                switch (e) {
                    case '"':
                    case '\\':
                    case '/':
                        b.append(e);
                        break;
                    case 'b':
                        b.append('\b');
                        break;
                    case 'f':
                        b.append('\f');
                        break;
                    case 'n':
                        b.append('\n');
                        break;
                    case 'r':
                        b.append('\r');
                        break;
                    case 't':
                        b.append('\t');
                        break;
                    case 'u':
                        if (pos + 4 > s.length()) {
                            throw new Malformed("a short \\u escape");
                        }
                        int v = 0;
                        for (int i = 0; i < 4; i++) {
                            int d = Character.digit(s.charAt(pos + i), 16);
                            if (d < 0) {
                                throw new Malformed("a bad \\u escape");
                            }
                            v = v * 16 + d;
                        }
                        pos += 4;
                        b.append((char) v);
                        break;
                    default:
                        throw new Malformed("a bad escape");
                }
            }
        }

        private Num number() throws Malformed {
            int start = pos;
            if (s.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= s.length()) {
                throw new Malformed("a bad number");
            }
            if (s.charAt(pos) == '0') {
                pos++;
            } else if (isDigit(s.charAt(pos))) {
                while (pos < s.length() && isDigit(s.charAt(pos))) {
                    pos++;
                }
            } else {
                throw new Malformed("a bad number");
            }
            if (pos < s.length() && s.charAt(pos) == '.') {
                pos++;
                digits();
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                    pos++;
                }
                digits();
            }
            return new Num(s.substring(start, pos));
        }

        private void digits() throws Malformed {
            int start = pos;
            while (pos < s.length() && isDigit(s.charAt(pos))) {
                pos++;
            }
            if (pos == start) {
                throw new Malformed("a bad number");
            }
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }
    }

    // ------------------------------------------------------------------
    // Writing
    // ------------------------------------------------------------------

    /** Thrown by {@link #quote} for a lone surrogate, which has no UTF-8 form. */
    static final class NotUnicode extends Exception {
        private static final long serialVersionUID = 1L;

        NotUnicode() {
            super("a lone surrogate", null, false, false);
        }
    }

    /**
     * Writes {@code s} as a JSON string: {@code "} and {@code \} escaped, the
     * short escapes for backspace, form feed, newline, carriage return and tab,
     * a six-byte escape (backslash, u, 00 and two hex digits) for any other control character, and everything else as
     * written (no HTML escaping; U+2028 and U+2029 raw, as the Node and Python
     * clients write them).
     *
     * @return the bytes of the string's content in UTF-8, quotes excluded
     */
    static int quote(StringBuilder out, String s) throws NotUnicode {
        out.append('"');
        int bytes = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    out.append("\\\"");
                    bytes += 2;
                    continue;
                case '\\':
                    out.append("\\\\");
                    bytes += 2;
                    continue;
                case '\b':
                    out.append("\\b");
                    bytes += 2;
                    continue;
                case '\f':
                    out.append("\\f");
                    bytes += 2;
                    continue;
                case '\n':
                    out.append("\\n");
                    bytes += 2;
                    continue;
                case '\r':
                    out.append("\\r");
                    bytes += 2;
                    continue;
                case '\t':
                    out.append("\\t");
                    bytes += 2;
                    continue;
                default:
                    break;
            }
            if (c < 0x20) {
                out.append("\\u00").append(HEX[c >> 4]).append(HEX[c & 0xf]);
                bytes += 6;
            } else if (c < 0x80) {
                out.append(c);
                bytes += 1;
            } else if (c < 0x800) {
                out.append(c);
                bytes += 2;
            } else if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    throw new NotUnicode();
                }
                out.append(c).append(s.charAt(++i));
                bytes += 4;
            } else if (Character.isLowSurrogate(c)) {
                throw new NotUnicode();
            } else {
                out.append(c);
                bytes += 3;
            }
        }
        out.append('"');
        return bytes;
    }

    private static final char[] HEX = "0123456789abcdef".toCharArray();
}
