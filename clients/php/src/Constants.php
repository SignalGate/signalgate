<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The identifying constants and the defaults of this client, the same values
 * as the Go, Node, Python and Java clients.
 *
 * There is no default host and no environment variable: the server URL is the
 * required base URL of {@see Client::__construct()}.
 */
final class Constants
{
    /** The client's name, the first product of its User-Agent. */
    public const SDK_NAME = 'signalgate-oss-php';

    /**
     * The release version of this client, the same for every component of a
     * SignalGate Open Source release; the User-Agent embeds it (composer.json
     * carries no version: a Composer package takes its version from its tag).
     */
    public const SDK_VERSION = '0.1.0-rc.1'; // set by make set-version

    /** The data-plane version this client speaks: it calls /v1/check and /v1/log only. */
    public const API_VERSION = 'v1';

    /**
     * Added to every error for a 401, a 404 or a refused redirect: such an
     * answer usually means the base URL points at something other than a
     * SignalGate Open Source server of this version.
     */
    public const BASE_URL_HINT = 'is base_url your SignalGate Open Source server?';

    /**
     * The most of an answer body the client reads (64 KiB). A 2xx answer that
     * is longer is malformed (check() fails open); a longer 5xx fails open
     * (check) or is retried (log) like any 5xx; only a longer 3xx or 4xx
     * answer gives a ServerException with an empty code (a redirect keeps
     * REDIRECT_REFUSED).
     */
    public const MAX_ANSWER_BYTES = 65536;

    /** The default deadline of one check, the answer's body included. */
    public const DEFAULT_CHECK_TIMEOUT_MS = 3000;

    /** The default deadline of each log attempt, the answer's body included. */
    public const DEFAULT_LOG_TIMEOUT_MS = 1000;

    /** The default size of the bounded log queue. */
    public const DEFAULT_LOG_QUEUE_CAPACITY = 10000;

    /** The default number of retries after the first log attempt. */
    public const DEFAULT_LOG_MAX_RETRIES = 3;

    /** The default base of the exponential backoff between log attempts. */
    public const DEFAULT_LOG_RETRY_BASE_MS = 200;

    /** Whether check() fails open by default. */
    public const DEFAULT_FAIL_OPEN = true;

    /** The verdict allow. */
    public const ACTION_ALLOW = 'allow';

    /** A shadow block: recorded but not enforced, so it does not block. */
    public const ACTION_DRY_RUN_BLOCK = 'dry_run_block';

    /** The verdict block, the only action that blocks. */
    public const ACTION_BLOCK = 'block';

    /**
     * The longest envelope sent as given (48 KiB, the server's bound),
     * measured as this client's JSON encoder writes the string's content:
     * escapes included, quotes excluded, in UTF-8 bytes. A longer one is sent
     * as {@see Constants::oversizedEnvelope()}.
     */
    public const MAX_ENVELOPE_BYTES = 49152;

    /**
     * The most distinct envelope_error codes and unknown actions a client
     * remembers for its once-only warnings; past that no warning is written.
     */
    public const MAX_DISTINCT_VALUES = 32;

    /** The longest wait between two log attempts, whatever the retry count and base. */
    public const MAX_BACKOFF_MS = 60000;

    /** How many log events close() and flush() have in flight at once on the client's own transport. */
    public const LOG_CONCURRENCY = 8;

    /** The prefix of every line the client logs. */
    public const LOG_PREFIX = 'signalgate-oss: ';

    /** The Composer package of this client. */
    public const PACKAGE_NAME = 'signalgate/signalgate-oss';

    private function __construct()
    {
    }

    /**
     * Sent in place of a longer envelope: "sgo1." followed by "A"s, one byte
     * over the bound. The server answers it as an envelope too long to open (a
     * verdict on check, a stored event on log), where the original could have
     * made the body pass the server's 64 KiB cap and get a 413.
     */
    public static function oversizedEnvelope(): string
    {
        return 'sgo1.' . str_repeat('A', self::MAX_ENVELOPE_BYTES + 1 - 5);
    }

    /**
     * The User-Agent this client sends:
     * signalgate-oss-php/<version> (php/<PHP_VERSION>; <os>), the os as the
     * other clients name it (darwin, linux, windows, or the lower-cased
     * family). The API key is never embedded here.
     */
    public static function userAgent(): string
    {
        return self::SDK_NAME . '/' . self::SDK_VERSION
            . ' (php/' . self::token(PHP_VERSION) . '; ' . self::token(strtolower(PHP_OS_FAMILY)) . ')';
    }

    /** $s without every byte outside visible ASCII, and without spaces, parentheses and semicolons. */
    private static function token(string $s): string
    {
        $t = preg_replace('/[^\x21-\x7e]|[();]/', '', $s);
        return $t === null || $t === '' ? 'unknown' : $t;
    }
}
