package ai.signalgate.oss;

import java.util.ResourceBundle;

/**
 * A {@link System.Logger} that writes nothing: pass {@link #INSTANCE} to
 * {@link Client.Builder#logger(System.Logger)} to silence the client.
 */
public final class DiscardLogger implements System.Logger {
    /** The one instance. */
    public static final DiscardLogger INSTANCE = new DiscardLogger();

    private DiscardLogger() {}

    @Override
    public String getName() {
        return Constants.LOGGER_NAME;
    }

    @Override
    public boolean isLoggable(Level level) {
        return false;
    }

    @Override
    public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {}

    @Override
    public void log(Level level, ResourceBundle bundle, String format, Object... params) {}
}
