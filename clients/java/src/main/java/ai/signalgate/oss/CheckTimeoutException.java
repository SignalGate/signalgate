package ai.signalgate.oss;

/**
 * A call's deadline passed before the answer was read: the check's (thrown by
 * {@code check} when fail-open is off), or a log attempt's (retried or dropped,
 * never thrown). It is not {@link java.util.concurrent.TimeoutException}.
 */
public final class CheckTimeoutException extends ClientException {
    private static final long serialVersionUID = 1L;

    /**
     * An exception with {@code message}, which must name no secret.
     *
     * @param message the message
     */
    public CheckTimeoutException(String message) {
        super(message);
    }

    /**
     * An exception with {@code message} and its cause.
     *
     * @param message the message
     * @param cause the cause
     */
    public CheckTimeoutException(String message, Throwable cause) {
        super(message, cause);
    }

    @Override
    public String errorType() {
        return "TimeoutError";
    }
}
