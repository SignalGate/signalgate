package ai.signalgate.oss;

import java.util.concurrent.CompletableFuture;

/**
 * The injectable HTTP seam, chiefly so tests can put a fake in place of the
 * network ({@link Client.Builder#transport(Transport)}); the production one is
 * {@link HttpTransport}. A transport sets its own headers: the client hands it
 * only the URL, the body and the attempt's {@link PostOptions}.
 */
public interface Transport extends AutoCloseable {
    /**
     * Starts one POST attempt of {@code body} to {@code url}. The future completes
     * with the answer, whatever its status; with no answer at all it completes
     * exceptionally with a {@link CheckTimeoutException} (the attempt's deadline,
     * {@link PostOptions#timeout()}, passed) or a {@link NetworkException}
     * (anything else). Cancelling the future ends the attempt at once: the
     * client cancels it at {@link Client#close(java.time.Duration)}'s deadline,
     * and when the calling thread of a check is interrupted.
     *
     * @param url the check or log URL
     * @param body the encoded event, the same bytes on every attempt
     * @param options the attempt's request id and deadline
     * @return the attempt
     */
    CompletableFuture<HttpResponse> post(String url, byte[] body, PostOptions options);

    /** Releases what the transport holds; the client calls it only on a transport it built. */
    @Override
    void close();
}
