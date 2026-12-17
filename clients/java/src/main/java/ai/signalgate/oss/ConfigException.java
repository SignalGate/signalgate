package ai.signalgate.oss;

/**
 * An invalid configuration ({@link Client.Builder#build()}), an event that cannot
 * be sent (a missing user_id, ip or method, text that is not valid Unicode, a
 * custom value that is not JSON), or a call on a closed client. No request is
 * made.
 */
public final class ConfigException extends ClientException {
    private static final long serialVersionUID = 1L;

    /**
     * An exception with {@code message}, which must name no secret and no event value.
     *
     * @param message the message
     */
    public ConfigException(String message) {
        super(message);
    }

    @Override
    public String errorType() {
        return "ConfigError";
    }
}
