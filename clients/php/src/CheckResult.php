<?php

declare(strict_types=1);

namespace SignalGate\Oss;

/**
 * The verdict check() returns.
 */
final class CheckResult
{
    /**
     * @param ?string $checkId          the server's UUIDv7 id of this check (the id the admin
     *                                  plane's explain route takes); null when the client failed open
     * @param string  $action           the verdict, verbatim: allow, dry_run_block, block, or an
     *                                  action of a later server
     * @param ?string $envelopeError    the server's code for an envelope it could not use (for
     *                                  example ENVELOPE_MISSING); null when the envelope was fine. The
     *                                  verdict is then the configured invalid_envelope_action, or a
     *                                  stricter one from a rule on request fields (ip, method,
     *                                  tenant_id, user_id)
     * @param ?int    $processingTimeUs the server's processing time in microseconds; null when the
     *                                  answer carries none
     * @param ?string $requestId        the X-Request-Id header of the server's answer; null when there
     *                                  was no answer or it had none
     * @param bool    $failedOpen       true only for an allow the client made up because the server
     *                                  gave no verdict (a timeout, no connection, a 5xx or a malformed
     *                                  answer); never read from the wire
     */
    public function __construct(
        public readonly ?string $checkId,
        public readonly string $action,
        public readonly ?string $envelopeError = null,
        public readonly ?int $processingTimeUs = null,
        public readonly ?string $requestId = null,
        public readonly bool $failedOpen = false,
    ) {
    }

    /** Whether the verdict blocks: only block does. */
    public function isBlock(): bool
    {
        return $this->action === Constants::ACTION_BLOCK;
    }
}
