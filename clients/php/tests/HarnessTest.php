<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use PHPUnit\Framework\AssertionFailedError;
use SignalGate\Oss\Tests\Support\ClientTestCase;

/** The tests' own harness: runChild() bounds every child it starts. */
final class HarnessTest extends ClientTestCase
{
    /**
     * A child still running at its deadline (here 1 s, for a child that
     * would sleep for 10) fails the test with the child's arguments and its
     * output, and is gone once runChild() returns.
     */
    public function testAChildPastItsDeadlineFailsTheTest(): void
    {
        $message = self::within(5000, static function (): ?string {
            try {
                self::runChild('echo "STARTED ", getmypid(), "\n"; sleep(10);', [], ['past its deadline'], 1.0);
            } catch (AssertionFailedError $e) {
                return $e->getMessage();
            }
            return null;
        });
        self::assertNotNull($message, 'the child ended by itself');
        self::assertStringStartsWith('runChild ["past its deadline"]: no end in 1 s', $message);
        self::assertSame(1, preg_match('/^STARTED (\d+)$/m', $message, $m), $message);
        if (function_exists('posix_kill')) {
            self::assertFalse(posix_kill((int) $m[1], 0), 'the child ' . $m[1] . ' runs');
        }
    }
}
