package ai.signalgate.oss;

import java.util.List;

/**
 * A 2xx check answer that is not a verdict: not one JSON object, no
 * {@code data} object, no string {@code action} and {@code check_id}, or longer
 * than {@link Constants#MAX_ANSWER_BYTES}. {@code check} fails open on it, and
 * throws it when fail-open is off. Its code is {@code MALFORMED_RESPONSE}.
 */
public final class MalformedResponseException extends ServerException {
    private static final long serialVersionUID = 1L;

    /** The message of every malformed answer. */
    static final String MESSAGE = "the answer has no string action and check_id, or is longer than 64 KiB";

    MalformedResponseException(int statusCode, String requestId) {
        super(statusCode, "MALFORMED_RESPONSE", MESSAGE, requestId, List.of(), null);
    }

    @Override
    public String errorType() {
        return "MalformedResponse";
    }
}
