package ai.signalgate.oss;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * One answer, whatever its status, as a {@link Transport} returns it. The body
 * holds at most {@link Constants#MAX_ANSWER_BYTES}; {@link #truncated()} reports
 * a longer answer, whose body is then null. {@link #bodyError()} is a
 * {@link CheckTimeoutException} or {@link NetworkException} when the status and
 * headers arrived but reading the body failed (the client then decides on the
 * status alone).
 */
public final class HttpResponse {
    private final int statusCode;
    private final Map<String, List<String>> headers;
    private final byte[] body;
    private final boolean truncated;
    private final ClientException bodyError;

    /**
     * An answer.
     *
     * @param statusCode the HTTP status, 100 to 999
     * @param headers the headers, by name (compared case-insensitively); null for none
     * @param body the body, at most {@link Constants#MAX_ANSWER_BYTES} bytes; null
     *     when the answer was truncated or its body could not be read
     * @param truncated whether the answer was longer than {@link Constants#MAX_ANSWER_BYTES}
     * @param bodyError null, or the {@link CheckTimeoutException} or
     *     {@link NetworkException} that ended the body's read
     * @throws IllegalArgumentException for a status out of range, a body over the
     *     cap, a truncated answer with a body, or another kind of body error
     */
    public HttpResponse(int statusCode, Map<String, List<String>> headers, byte[] body, boolean truncated,
            ClientException bodyError) {
        if (statusCode < 100 || statusCode > 999) {
            throw new IllegalArgumentException("the status of an answer is 100 to 999");
        }
        if (body != null && (body.length > Constants.MAX_ANSWER_BYTES || truncated)) {
            throw new IllegalArgumentException("a body holds at most MAX_ANSWER_BYTES, and a truncated answer none");
        }
        if (bodyError != null && !(bodyError instanceof CheckTimeoutException) && !(bodyError instanceof NetworkException)) {
            throw new IllegalArgumentException("a body error is a CheckTimeoutException or a NetworkException");
        }
        this.statusCode = statusCode;
        Map<String, List<String>> h = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        if (headers != null) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey() == null || e.getValue() == null) {
                    continue;
                }
                h.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).addAll(e.getValue());
            }
            h.replaceAll((k, v) -> List.copyOf(v));
        }
        this.headers = Collections.unmodifiableMap(h);
        this.body = body == null ? null : body.clone();
        this.truncated = truncated;
        this.bodyError = bodyError;
    }

    /**
     * The HTTP status.
     *
     * @return the status
     */
    public int statusCode() {
        return statusCode;
    }

    /**
     * Every header, by name compared case-insensitively.
     *
     * @return the headers, unmodifiable
     */
    public Map<String, List<String>> headers() {
        return headers;
    }

    /**
     * The first value of the header {@code name}, compared case-insensitively.
     *
     * @param name the header
     * @return the value, or null when the answer has none or it is empty
     */
    public String header(String name) {
        List<String> v = headers.get(name);
        if (v == null || v.isEmpty() || v.get(0) == null || v.get(0).isEmpty()) {
            return null;
        }
        return v.get(0);
    }

    /**
     * The body.
     *
     * @return a copy of the body, or null when the answer was truncated or its body could not be read
     */
    public byte[] body() {
        return body == null ? null : body.clone();
    }

    /** The body itself, for the client's own reading. */
    byte[] bodyBytes() {
        return body;
    }

    /**
     * Whether the answer was longer than {@link Constants#MAX_ANSWER_BYTES}.
     *
     * @return true for a longer answer
     */
    public boolean truncated() {
        return truncated;
    }

    /**
     * The error that ended reading the body after the status and headers arrived.
     *
     * @return a {@link CheckTimeoutException} or {@link NetworkException}, or null
     */
    public ClientException bodyError() {
        return bodyError;
    }

    @Override
    public String toString() {
        return "HttpResponse[status=" + statusCode + ", bodyBytes=" + (body == null ? "none" : body.length)
                + ", truncated=" + truncated + ", bodyError=" + (bodyError == null ? "none" : bodyError.errorType()) + "]";
    }
}
