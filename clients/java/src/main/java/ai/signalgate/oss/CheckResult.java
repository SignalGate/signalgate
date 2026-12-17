package ai.signalgate.oss;

/**
 * The verdict returned by {@link Client#check(Event)}. Only
 * {@link Constants#ACTION_BLOCK} blocks: use {@link #isBlock()}. An action this
 * client does not know (from a later server) is passed through verbatim with a
 * warning and does not block.
 */
public final class CheckResult {
    private final String checkId;
    private final String action;
    private final String envelopeError;
    private final Long processingTimeUs;
    private final String requestId;
    private final boolean failedOpen;

    CheckResult(String checkId, String action, String envelopeError, Long processingTimeUs, String requestId,
            boolean failedOpen) {
        this.checkId = checkId;
        this.action = action;
        this.envelopeError = envelopeError;
        this.processingTimeUs = processingTimeUs;
        this.requestId = requestId;
        this.failedOpen = failedOpen;
    }

    /** The allow the client makes up when the server gave no verdict. */
    static CheckResult failedOpen(String requestId) {
        return new CheckResult(null, Constants.ACTION_ALLOW, null, null, requestId, true);
    }

    /**
     * The server's UUIDv7 id of this check (the id the admin plane's explain
     * route takes).
     *
     * @return the id, or null when the client failed open
     */
    public String checkId() {
        return checkId;
    }

    /**
     * The verdict, verbatim: {@code allow}, {@code dry_run_block}, {@code block}
     * or an action of a later server.
     *
     * @return the action
     */
    public String action() {
        return action;
    }

    /**
     * Whether the verdict blocks: only {@code block} does.
     *
     * @return true for block
     */
    public boolean isBlock() {
        return Constants.ACTION_BLOCK.equals(action);
    }

    /**
     * The server's code for an envelope it could not use (for example
     * {@code ENVELOPE_MISSING}); the verdict is then the configured
     * invalid_envelope_action, or a stricter one from a rule on request
     * fields (ip, method, tenant_id, user_id).
     *
     * @return the code, or null when the envelope was fine
     */
    public String envelopeError() {
        return envelopeError;
    }

    /**
     * The server's processing time in microseconds.
     *
     * @return the time, or null when the answer carries none
     */
    public Long processingTimeUs() {
        return processingTimeUs;
    }

    /**
     * The X-Request-Id header of the server's answer.
     *
     * @return the id, or null when there was no answer or it had none
     */
    public String requestId() {
        return requestId;
    }

    /**
     * True only for an allow the client made up because the server could not
     * give a verdict (a timeout, no connection, a 5xx or a malformed answer).
     * It is never read from the wire.
     *
     * @return whether the client failed open
     */
    public boolean failedOpen() {
        return failedOpen;
    }

    @Override
    public String toString() {
        return "CheckResult[action=" + action + ", checkId=" + checkId + ", envelopeError=" + envelopeError
                + ", processingTimeUs=" + processingTimeUs + ", requestId=" + requestId + ", failedOpen=" + failedOpen + "]";
    }
}
