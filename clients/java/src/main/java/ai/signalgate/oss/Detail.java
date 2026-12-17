package ai.signalgate.oss;

import java.io.Serializable;

/**
 * One entry of a server error's details: the request field and what is wrong
 * with it (for example field {@code ip}, issue {@code invalid}).
 *
 * @param field the request field ({@code ""} when the answer names none)
 * @param issue what is wrong with it ({@code ""} when the answer names none)
 * @param message the server's text, or {@code null} when it gives none
 */
public record Detail(String field, String issue, String message) implements Serializable {
    private static final long serialVersionUID = 1L;
}
