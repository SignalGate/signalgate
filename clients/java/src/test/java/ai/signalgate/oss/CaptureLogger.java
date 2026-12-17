package ai.signalgate.oss;

import java.lang.System.Logger.Level;
import java.text.MessageFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.ResourceBundle;

/** A {@link System.Logger} that keeps every line at every level, for the tests. */
final class CaptureLogger implements System.Logger {
    record Line(Level level, String text) {}

    private final List<Line> lines = new ArrayList<>();

    @Override
    public String getName() {
        return "test";
    }

    @Override
    public boolean isLoggable(Level level) {
        return true;
    }

    @Override
    public synchronized void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
        lines.add(new Line(level, msg));
    }

    @Override
    public synchronized void log(Level level, ResourceBundle bundle, String format, Object... params) {
        lines.add(new Line(level, params == null || params.length == 0 ? format : MessageFormat.format(format, params)));
    }

    synchronized List<Line> lines() {
        return List.copyOf(lines);
    }

    int count(Level level) {
        int n = 0;
        for (Line l : lines()) {
            if (l.level() == level) {
                n++;
            }
        }
        return n;
    }

    /** Every line, one per line, for messages. */
    String dump() {
        StringBuilder b = new StringBuilder();
        for (Line l : lines()) {
            b.append(l.level()).append(' ').append(l.text()).append('\n');
        }
        return b.toString();
    }
}
