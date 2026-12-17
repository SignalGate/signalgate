package ai.signalgate.oss;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.util.Map;

/**
 * The input of both {@link Client#check(Event)} and {@link Client#log(Event)}:
 * one request of an end user at one step of your funnel. Build one with
 * {@link #builder(String, String, String)}; an event is immutable, apart from the
 * custom map you hand it.
 *
 * <p>{@code userId}, {@code ip} and {@code method} are required (null or empty is
 * a missing member). The server bounds {@code userId} and {@code method} to 128
 * characters and validates {@code ip}; the client sends them unchanged. Pass the
 * client IP your framework derives from its trusted-proxy setting.
 *
 * <p>The timestamp is optional: none means now, taken when {@code check} is
 * called or {@code log} enqueues the event (a retried log resends the same
 * value). An {@link Instant}, {@link OffsetDateTime} or {@link ZonedDateTime} is
 * sent as UTC RFC 3339 with milliseconds; a string is sent as given.
 *
 * <p>The envelope is the opaque {@code sgo1.…} string from the browser collector,
 * forwarded verbatim; leave it null or empty when the collector could not run
 * (the server then answers envelope_error {@code ENVELOPE_MISSING}). One longer
 * than the server accepts (48 KiB as the JSON body carries it, escapes
 * included) is replaced by a fixed oversized envelope, which the server answers
 * as an invalid envelope; the first replacement is logged at WARN.
 *
 * <p>The custom map is an optional JSON object of your own (the server takes at
 * most 16 keys and 1 KiB): null is left out, an empty map is sent as {}. Its
 * keys are strings; its values are null, {@link String}, {@link Boolean}, a
 * {@link Number} of the JDK ({@code Integer}, {@code Long}, {@code Short},
 * {@code Byte}, {@code BigInteger}, {@code BigDecimal}, and a finite
 * {@code Double} or {@code Float}), a {@link java.util.List} or another such
 * map. It is encoded when {@code check} or {@code log} is called, so the map may
 * be reused or changed as soon as the call returns. Integers keep every digit,
 * and a float is written as {@code Double.toString} or {@code Float.toString}
 * writes it, which reads back as the same value.
 */
public final class Event {
    private final String userId;
    private final String ip;
    private final String method;
    /** An Instant, an OffsetDateTime, a ZonedDateTime, a String or null. */
    private final Object timestamp;
    private final String envelope;
    private final Map<String, ?> custom;

    private Event(Builder b) {
        this.userId = b.userId;
        this.ip = b.ip;
        this.method = b.method;
        this.timestamp = b.timestamp;
        this.envelope = b.envelope;
        this.custom = b.custom;
    }

    /**
     * A builder of an event with its three required members.
     *
     * @param userId your id of the end user
     * @param ip the end user's IP address, from your framework's trusted-proxy setting
     * @param method the funnel step, for example {@code signup}
     * @return the builder
     */
    public static Builder builder(String userId, String ip, String method) {
        return new Builder(userId, ip, method);
    }

    /**
     * Your id of the end user.
     *
     * @return the user id as given
     */
    public String userId() {
        return userId;
    }

    /**
     * The end user's IP address.
     *
     * @return the ip as given
     */
    public String ip() {
        return ip;
    }

    /**
     * The funnel step.
     *
     * @return the method as given
     */
    public String method() {
        return method;
    }

    /**
     * The timestamp as given: an {@link Instant}, an {@link OffsetDateTime}, a
     * {@link ZonedDateTime} or a {@link String}.
     *
     * @return the timestamp, or null for now
     */
    public Object timestamp() {
        return timestamp;
    }

    /**
     * The collector's envelope.
     *
     * @return the envelope, or null
     */
    public String envelope() {
        return envelope;
    }

    /**
     * Your custom object, the map you gave (not a copy).
     *
     * @return the map, or null
     */
    public Map<String, ?> custom() {
        return custom;
    }

    /**
     * A builder of a {@link Event}. It checks nothing: {@code check} and
     * {@code log} validate the event when it is sent.
     */
    public static final class Builder {
        private String userId;
        private String ip;
        private String method;
        private Object timestamp;
        private String envelope;
        private Map<String, ?> custom;

        private Builder(String userId, String ip, String method) {
            this.userId = userId;
            this.ip = ip;
            this.method = method;
        }

        /**
         * Sets your id of the end user.
         *
         * @param userId the user id
         * @return this builder
         */
        public Builder userId(String userId) {
            this.userId = userId;
            return this;
        }

        /**
         * Sets the end user's IP address.
         *
         * @param ip the ip
         * @return this builder
         */
        public Builder ip(String ip) {
            this.ip = ip;
            return this;
        }

        /**
         * Sets the funnel step.
         *
         * @param method the method
         * @return this builder
         */
        public Builder method(String method) {
            this.method = method;
            return this;
        }

        /**
         * Sets the time of the request; null means now.
         *
         * @param timestamp the time
         * @return this builder
         */
        public Builder timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /**
         * Sets the time of the request (sent in UTC); null means now.
         *
         * @param timestamp the time
         * @return this builder
         */
        public Builder timestamp(OffsetDateTime timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /**
         * Sets the time of the request (sent in UTC); null means now.
         *
         * @param timestamp the time
         * @return this builder
         */
        public Builder timestamp(ZonedDateTime timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /**
         * Sets the time of the request as RFC 3339 text, sent as given (the
         * server validates it); null means now, and an empty string is refused
         * when the event is sent.
         *
         * @param timestamp the text
         * @return this builder
         */
        public Builder timestamp(String timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /**
         * Sets the collector's {@code sgo1.…} envelope; null or empty leaves it out.
         *
         * @param envelope the envelope
         * @return this builder
         */
        public Builder envelope(String envelope) {
            this.envelope = envelope;
            return this;
        }

        /**
         * Sets your custom JSON object; null leaves it out.
         *
         * @param custom the map, read when the event is sent
         * @return this builder
         */
        public Builder custom(Map<String, ?> custom) {
            this.custom = custom;
            return this;
        }

        /**
         * The event.
         *
         * @return a new event
         */
        public Event build() {
            return new Event(this);
        }
    }
}
