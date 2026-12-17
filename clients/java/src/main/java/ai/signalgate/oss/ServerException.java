package ai.signalgate.oss;

import java.util.List;

/**
 * An answer that refuses the request: a 3xx (a redirect is never followed), a
 * 4xx, and, when fail-open is off, a 5xx or a malformed 2xx
 * ({@link MalformedResponseException}). A 4xx is a bug in the integration (a bad
 * API key, a base URL that is not this server, a bad event); a bad envelope
 * never gives one (it is a 200 verdict with an envelope error).
 *
 * <p>{@link #getMessage()} renders {@code [<status>] <code>: <message>; <hint>},
 * leaving out the parts the answer did not carry.
 */
public sealed class ServerException extends ClientException permits MalformedResponseException {
    private static final long serialVersionUID = 1L;

    /** The HTTP status of the answer. */
    private final int statusCode;
    /** The answer's error code, {@code REDIRECT_REFUSED} for a 3xx, {@code ""} when it carries none. */
    private final String code;
    /** The server's message, verbatim ({@code ""} when it gives none). */
    private final String serverMessage;
    /** The error body's request_id, else the answer's X-Request-Id, else null. */
    private final String requestId;
    /** The body's details, never null (an array, so the exception stays serializable). */
    private final Detail[] details;
    /** {@link Constants#BASE_URL_HINT} for a 401, a 404 or a refused redirect, else null. */
    private final String hint;

    ServerException(int statusCode, String code, String serverMessage, String requestId, List<Detail> details, String hint) {
        super(render(statusCode, code, serverMessage, hint));
        this.statusCode = statusCode;
        this.code = code == null ? "" : code;
        this.serverMessage = serverMessage == null ? "" : serverMessage;
        this.requestId = requestId;
        this.details = details == null ? new Detail[0] : details.toArray(new Detail[0]);
        this.hint = hint;
    }

    /**
     * The HTTP status of the answer.
     *
     * @return the status
     */
    public int statusCode() {
        return statusCode;
    }

    /**
     * The error code of the answer's body (for example {@code UNAUTHORIZED}),
     * {@code REDIRECT_REFUSED} for a 3xx, {@code MALFORMED_RESPONSE} for a
     * malformed 2xx, and {@code ""} when the answer carries no SignalGate Open
     * Source error (another kind of server, or a body over
     * {@link Constants#MAX_ANSWER_BYTES}).
     *
     * @return the code, never null
     */
    public String code() {
        return code;
    }

    /**
     * The server's message, verbatim; {@code ""} when it gives none.
     *
     * @return the message, never null
     */
    public String serverMessage() {
        return serverMessage;
    }

    /**
     * The request_id of the error body, else the answer's X-Request-Id header.
     *
     * @return the request id, or null when the answer carries none
     */
    public String requestId() {
        return requestId;
    }

    /**
     * The body's details, for example the fields a 400 names.
     *
     * @return the details, empty when there are none
     */
    public List<Detail> details() {
        return List.of(details);
    }

    /**
     * {@link Constants#BASE_URL_HINT} for a 401, a 404 or a refused redirect;
     * {@link #getMessage()} ends with it.
     *
     * @return the hint, or null
     */
    public String hint() {
        return hint;
    }

    @Override
    public String errorType() {
        return "ServerError";
    }

    static String render(int statusCode, String code, String message, String hint) {
        String c = code == null ? "" : code;
        String m = message == null ? "" : message;
        StringBuilder b = new StringBuilder();
        b.append('[').append(statusCode).append(']');
        if (!c.isEmpty()) {
            b.append(' ').append(c);
        }
        if (!m.isEmpty() && !c.isEmpty()) {
            b.append(": ").append(m);
        } else if (!m.isEmpty()) {
            b.append(' ').append(m);
        } else if (c.isEmpty()) {
            b.append(" the answer carries no SignalGate Open Source error");
        }
        if (hint != null && !hint.isEmpty()) {
            b.append("; ").append(hint);
        }
        return b.toString();
    }
}
