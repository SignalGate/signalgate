package ai.signalgate.oss;

import java.lang.System.Logger.Level;
import java.util.HashSet;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The client's lines, written to a {@link System.Logger} (by default
 * {@code System.getLogger("ai.signalgate.oss")}, which goes to
 * java.util.logging unless a bridge is installed):
 * <ul>
 *   <li>INFO once, when the client is built: the server it calls
 *       ({@code scheme://host:port} only);</li>
 *   <li>WARN once per distinct envelope_error code and once per distinct
 *       unknown action a check answer carries;</li>
 *   <li>WARN for every log event the server refuses (a 3xx or 4xx) and every
 *       event {@code log} cannot encode, once for the first queue-full drop and
 *       once for the first envelope replaced for its length;</li>
 *   <li>DEBUG for what an outage causes (a failed-open check, a retried or
 *       exhausted log, a drop at close); the counters count each failed-open
 *       check and each drop;</li>
 *   <li>ERROR only for an injected transport that fails in a way no transport
 *       should.</li>
 * </ul>
 * Each line is {@code signalgate-oss: <message> key=value ...}. No line carries
 * the API key, a request body, an event value or a URL other than the server's
 * {@code scheme://host:port}. A logger that throws never reaches the caller or
 * the log thread.
 */
final class Log {
    private static final Pattern PLAIN = Pattern.compile("[^\\s\"=]+");

    private final System.Logger logger;

    Log(System.Logger logger) {
        this.logger = logger;
    }

    void debug(String msg, Object... kv) {
        emit(Level.DEBUG, msg, kv);
    }

    void info(String msg, Object... kv) {
        emit(Level.INFO, msg, kv);
    }

    void warn(String msg, Object... kv) {
        emit(Level.WARNING, msg, kv);
    }

    void error(String msg, Object... kv) {
        emit(Level.ERROR, msg, kv);
    }

    private void emit(Level level, String msg, Object[] kv) {
        try {
            if (!logger.isLoggable(level)) {
                return;
            }
            // The variant without parameters, so no logger reads the line as
            // a MessageFormat pattern.
            logger.log(level, (ResourceBundle) null, line(msg, kv), (Throwable) null);
        } catch (VirtualMachineError e) {
            throw e;
        } catch (Throwable e) {
            // A failing logger must never reach the caller or the log thread.
        }
    }

    /** {@code signalgate-oss: msg key=value key="value with spaces"}; a null value is left out. */
    static String line(String msg, Object... kv) {
        StringBuilder b = new StringBuilder(Constants.LOG_PREFIX).append(msg);
        for (int i = 0; i + 1 < kv.length; i += 2) {
            Object v = kv[i + 1];
            if (v == null) {
                continue;
            }
            String text = String.valueOf(v);
            b.append(' ').append(kv[i]).append('=');
            if (PLAIN.matcher(text).matches()) {
                b.append(text);
            } else {
                StringBuilder q = new StringBuilder();
                try {
                    Json.quote(q, text);
                } catch (Json.NotUnicode e) {
                    q.setLength(0);
                    q.append("\"(not valid Unicode)\"");
                }
                b.append(q);
            }
        }
        return b.toString();
    }

    /** Remembers up to {@link Constants#MAX_DISTINCT} values, for the once-only warnings. */
    static final class OnceSet {
        private final Set<String> seen = new HashSet<>();

        /** Whether {@code v} is new (and remembers it); a value past the bound is never new. */
        synchronized boolean first(String v) {
            if (seen.contains(v) || seen.size() >= Constants.MAX_DISTINCT) {
                return false;
            }
            seen.add(v);
            return true;
        }
    }
}
