package ai.signalgate.oss;

/**
 * The sealed root of the client's exceptions. Every exception this client
 * throws by design is one of its four kinds, so a caller can tell a client
 * error from any other: {@link ConfigException}, {@link CheckTimeoutException},
 * {@link NetworkException} and {@link ServerException} (with its subclass
 * {@link MalformedResponseException}).
 *
 * <p>No message carries the API key, an event value or any part of the base URL
 * beyond the server's {@code scheme://host:port}.
 */
public abstract sealed class ClientException extends RuntimeException
        permits ConfigException, CheckTimeoutException, NetworkException, ServerException {
    private static final long serialVersionUID = 1L;

    ClientException(String message) {
        super(message);
    }

    ClientException(String message, Throwable cause) {
        super(message, cause);
    }

    /**
     * The error's type name, as the DEBUG line's {@code error_type} shows it:
     * {@code ConfigError}, {@code TimeoutError}, {@code NetworkError},
     * {@code ServerError} or {@code MalformedResponse}, the same in every client
     * whatever its class names.
     *
     * @return the type name
     */
    public abstract String errorType();
}
