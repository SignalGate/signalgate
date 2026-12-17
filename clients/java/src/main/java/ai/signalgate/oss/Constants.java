package ai.signalgate.oss;

import java.util.Locale;

/**
 * The identifying constants and the defaults of this client, the same values as
 * the Go, Node and Python clients.
 *
 * <p>There is no default host and no environment variable: the server URL is the
 * required base URL of {@link Client#builder(String, String)}.
 */
public final class Constants {
    private Constants() {}

    /** The client's name, the first product of its User-Agent. */
    public static final String SDK_NAME = "signalgate-oss-java";

    /**
     * The release version of this client, the same for every component of a
     * SignalGate Open Source release; the User-Agent embeds it, and pom.xml
     * carries the same value.
     */
    public static final String SDK_VERSION = "0.1.0-rc.1"; // set by make set-version

    /** The data-plane version this client speaks: it calls {@code /v1/check} and {@code /v1/log} only. */
    public static final String API_VERSION = "v1";

    /** The name of the default {@link System.Logger} the client writes to. */
    public static final String LOGGER_NAME = "ai.signalgate.oss";

    /**
     * Added to every error for a 401, a 404 or a refused redirect: such an answer
     * usually means the base URL points at something other than a SignalGate
     * Open Source server of this version.
     */
    public static final String BASE_URL_HINT = "is base_url your SignalGate Open Source server?";

    /**
     * The most of an answer body the client reads (64 KiB). A 2xx answer that is
     * longer is malformed ({@code check} fails open); a longer 5xx fails open
     * ({@code check}) or is retried ({@code log}) like any 5xx; only a longer 3xx
     * or 4xx answer gives a {@link ServerException} with an empty code.
     */
    public static final int MAX_ANSWER_BYTES = 64 * 1024;

    /** The default deadline of one check, the answer's body included. */
    public static final int DEFAULT_CHECK_TIMEOUT_MS = 3000;
    /** The default deadline of each log attempt, the answer's body included. */
    public static final int DEFAULT_LOG_TIMEOUT_MS = 1000;
    /** The default size of the bounded log queue. */
    public static final int DEFAULT_LOG_QUEUE_CAPACITY = 10000;
    /** The default number of retries after the first log attempt. */
    public static final int DEFAULT_LOG_MAX_RETRIES = 3;
    /** The default base of the exponential backoff between log attempts. */
    public static final int DEFAULT_LOG_RETRY_BASE_MS = 200;
    /** Whether {@code check} fails open by default. */
    public static final boolean DEFAULT_FAIL_OPEN = true;

    /** The verdict allow. */
    public static final String ACTION_ALLOW = "allow";
    /** A shadow block: recorded but not enforced, so it does not block. */
    public static final String ACTION_DRY_RUN_BLOCK = "dry_run_block";
    /** The verdict block, the only action that blocks. */
    public static final String ACTION_BLOCK = "block";

    /**
     * The longest envelope sent as given (48 KiB, the server's bound), measured
     * as this client's JSON encoder writes the string's content: escapes
     * included, quotes excluded, in UTF-8 bytes.
     */
    static final int MAX_ENVELOPE_BYTES = 48 * 1024;

    /**
     * Sent in place of a longer envelope: {@code sgo1.} followed by {@code A}s,
     * one byte over the bound. The server answers it as an envelope too long to
     * open (public code {@code INVALID_PAYLOAD}): a verdict on check and a stored
     * event on log, where the original could have made the body pass the
     * server's 64 KiB cap and get a 413.
     */
    static final String OVERSIZED_ENVELOPE = "sgo1." + "A".repeat(MAX_ENVELOPE_BYTES + 1 - "sgo1.".length());

    /**
     * The most distinct envelope_error codes and unknown actions a client
     * remembers for its once-only warnings; past that no warning is written.
     */
    static final int MAX_DISTINCT = 32;

    /** The longest wait between two log attempts, whatever the retry count and base. */
    static final long MAX_BACKOFF_MS = 60_000;

    /** How long close waits, after its deadline halted the work in flight, for the log thread to finish the event in flight. */
    static final long CLOSE_GRACE_MS = 100;

    /** The name of the thread that delivers the log queue. */
    static final String LOG_THREAD_NAME = "signalgate-oss-log";

    /** The prefix of the name of each transport's deadline thread (a number follows). */
    static final String DEADLINE_THREAD_PREFIX = "signalgate-oss-deadline-";

    /** The prefix of the name of each thread of a transport's HTTP client (a number follows). */
    static final String HTTP_THREAD_PREFIX = "signalgate-oss-http-";

    /** The prefix of every line the client logs. */
    static final String LOG_PREFIX = "signalgate-oss: ";

    /**
     * The User-Agent this client sends:
     * {@code signalgate-oss-java/<version> (java/<java.version>; <os>)}. The API
     * key is never embedded here.
     *
     * @return the User-Agent header value
     */
    public static String userAgent() {
        return SDK_NAME + "/" + SDK_VERSION + " (java/" + token(System.getProperty("java.version", "unknown")) + "; "
                + osToken(System.getProperty("os.name", "unknown")) + ")";
    }

    /** The operating system as the other clients name it: darwin, linux, windows or the lower-cased name. */
    static String osToken(String osName) {
        String os = osName.toLowerCase(Locale.ROOT);
        if (os.startsWith("mac") || os.startsWith("darwin")) {
            return "darwin";
        }
        if (os.startsWith("windows")) {
            return "windows";
        }
        if (os.startsWith("linux")) {
            return "linux";
        }
        return token(os);
    }

    /** {@code s} with every character outside visible ASCII, and every space, parenthesis and semicolon, left out. */
    private static String token(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c > ' ' && c < 0x7f && c != '(' && c != ')' && c != ';') {
                b.append(c);
            }
        }
        return b.length() == 0 ? "unknown" : b.toString();
    }
}
