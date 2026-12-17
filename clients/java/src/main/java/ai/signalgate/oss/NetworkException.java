package ai.signalgate.oss;

/**
 * No answer arrived: a DNS, connection, TLS or I/O failure (thrown by
 * {@code check} when fail-open is off), or the calling thread was interrupted
 * while {@code check} waited (always thrown: the caller stopped waiting, the
 * server did not fail).
 */
public final class NetworkException extends ClientException {
    private static final long serialVersionUID = 1L;

    /**
     * An exception with {@code message}, which must name no secret.
     *
     * @param message the message
     */
    public NetworkException(String message) {
        super(message);
    }

    /**
     * An exception with {@code message} and its cause.
     *
     * @param message the message
     * @param cause the cause
     */
    public NetworkException(String message, Throwable cause) {
        super(message, cause);
    }

    @Override
    public String errorType() {
        return "NetworkError";
    }
}
