package ai.signalgate.oss;

import java.time.Duration;

/**
 * What the client hands a {@link Transport} for one attempt.
 *
 * @param requestId the fresh X-Request-Id of this attempt
 * @param timeout the attempt's deadline, from the call of {@code post}: it covers
 *     resolving the name, connecting (TLS and a proxy tunnel included), the
 *     headers and the whole body
 */
public record PostOptions(String requestId, Duration timeout) {}
