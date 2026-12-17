<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use SignalGate\Oss\Client;
use SignalGate\Oss\ConfigException;
use SignalGate\Oss\DiscardLogger;
use SignalGate\Oss\ErrorLogLogger;
use SignalGate\Oss\Logger;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\FakeTransport;
use SignalGate\Oss\Tests\Support\Stub;

/** Where the lines go: the default logger, a silent one, a failing one and a PSR-3 one. */
final class LoggingTest extends ClientTestCase
{
    /** Runs $body in a child PHP with error_log set to a file; returns the file's lines. */
    private static function errorLogOf(string $body, string ...$args): array
    {
        $dir = sys_get_temp_dir() . '/sgoss-php-log-' . bin2hex(random_bytes(4));
        mkdir($dir);
        $script = $dir . '/run.php';
        $log = $dir . '/error.log';
        $autoload = var_export(dirname(__DIR__) . '/vendor/autoload.php', true);
        // The script sets error_log itself: php -d reads a value that starts
        // with a letter as INI, where "~" is an operator, so a Windows temp
        // path such as C:\Users\RUNNER~1\... would end at its "~".
        $prologue = "ini_set('log_errors', '1'); ini_set('error_log', " . var_export($log, true) . '); require ' . $autoload . ';';
        file_put_contents($script, str_starts_with($body, 'namespace ')
            ? "<?php declare(strict_types=1);\nnamespace { " . $prologue . " }\n" . $body
            : '<?php declare(strict_types=1); ' . $prologue . "\nuse SignalGate\\Oss\\{Client, Event, ErrorLogLogger};\n" . $body);
        $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script);
        foreach ($args as $a) {
            $cmd .= ' ' . escapeshellarg($a);
        }
        exec($cmd . ' 2>&1', $out, $code);
        $lines = is_file($log) ? (file($log, FILE_IGNORE_NEW_LINES) ?: []) : [];
        @unlink($log);
        unlink($script);
        rmdir($dir);
        self::assertSame(0, $code, implode("\n", $out));
        // error_log() writes "[date] <line>" to a file.
        return array_map(static fn (string $l): string => (string) preg_replace('/^\[[^\]]*\] /', '', $l), $lines);
    }

    /**
     * The default logger is PHP's error_log() from WARNING up: the INFO line
     * of the constructor is not written, a warning is, as "<LEVEL> <line>".
     */
    public function testTheDefaultLoggerIsErrorLogFromWarningUp(): void
    {
        $s = $this->stubAnswering(Stub::verdict('future-action'));
        $lines = self::errorLogOf('$c = new Client($argv[1], "sgk_test-placeholder"); $c->check(new Event("u", "198.51.100.7", "m"));',
            $s->url);
        self::assertCount(1, $lines, implode("\n", $lines));
        self::assertStringStartsWith('WARNING signalgate-oss: check answered with an unknown action; it is passed through', $lines[0]);
        $lines = self::errorLogOf('$c = new Client($argv[1], "sgk_test-placeholder", logger: new ErrorLogLogger("info"));', $s->url);
        self::assertSame(['INFO signalgate-oss: client ready server=' . $s->url . ' version=' . \SignalGate\Oss\Constants::SDK_VERSION],
            $lines);
        try {
            new ErrorLogLogger('notice');
            self::fail('accepted');
        } catch (ConfigException $e) {
            self::assertSame('minimumLevel must be debug, info, warning or error', $e->getMessage());
        }
    }

    /** DiscardLogger silences the client. */
    public function testTheDiscardLoggerWritesNothing(): void
    {
        $s = $this->stubAnswering(Stub::verdict('future-action'));
        $lines = self::errorLogOf('$c = new Client($argv[1], "sgk_test-placeholder", logger: new SignalGate\Oss\DiscardLogger());'
            . '$c->check(new Event("u", "198.51.100.7", "m")); $c->log(new Event("", "", "")); $c->close();', $s->url);
        self::assertSame([], $lines);
    }

    /** A logger that throws never reaches the caller: check, log, flush and close go on. */
    public function testAFailingLoggerNeverReachesTheCaller(): void
    {
        $failing = new class () implements Logger {
            public int $calls = 0;

            public function log(string $level, string $message, array $context = []): void
            {
                $this->calls++;
                throw new \RuntimeException('the logger is broken');
            }
        };
        $t = FakeTransport::verdict('future-action', 'CODE');
        $c = new Client('http://127.0.0.1:1', self::KEY, transport: $t, logger: $failing);
        self::assertSame('future-action', $c->check(self::sampleEvent())->action);
        $c->log(self::sampleEvent());
        $c->log(null);
        $c->flush();
        $c->close();
        self::assertCount(2, $t->calls, 'the check and the log');
        self::assertSame(['log_dropped_total{reason="invalid_event"}' => 1], $c->metrics()->snapshotFlat());
        self::assertGreaterThanOrEqual(4, $failing->calls);
    }

    /** A PSR-3 logger (Psr\Log\LoggerInterface, which the client needs no package for) is taken as it is. */
    public function testAPsr3LoggerIsTaken(): void
    {
        $s = $this->stubAnswering(Stub::verdict('future-action'));
        $lines = self::errorLogOf(<<<'PHP'
            namespace Psr\Log { if (!interface_exists(LoggerInterface::class)) { interface LoggerInterface {
                public function log($level, string|\Stringable $message, array $context = []): void; } } }
            namespace App {
                final class Psr3 implements \Psr\Log\LoggerInterface {
                    public function log($level, string|\Stringable $message, array $context = []): void {
                        error_log("psr " . $level . " " . $message . " " . json_encode($context, JSON_UNESCAPED_SLASHES));
                    }
                }
                $c = new \SignalGate\Oss\Client($argv[1], "sgk_test-placeholder", logger: new Psr3());
                $c->check(new \SignalGate\Oss\Event("u", "198.51.100.7", "m"));
            }
            PHP, $s->url);
        self::assertCount(2, $lines, implode("\n", $lines));
        self::assertStringStartsWith('psr info signalgate-oss: client ready server=' . $s->url, $lines[0]);
        self::assertStringEndsWith('{"server":"' . $s->url . '","version":"' . \SignalGate\Oss\Constants::SDK_VERSION . '"}', $lines[0]);
        self::assertStringStartsWith('psr warning signalgate-oss: check answered with an unknown action', $lines[1]);
    }

    /** A value with a space, a quote or "=" is quoted in the line, and the context carries it as it is. */
    public function testTheLineFormat(): void
    {
        [$c, $logs] = $this->client('http://127.0.0.1:1', transport: FakeTransport::verdict('two words="x"'));
        $c->check(self::sampleEvent());
        $warn = $logs->at('warning')[0];
        self::assertStringContainsString(' action="two words=\"x\"" request_id=req-1', $warn[1]);
        self::assertSame('two words="x"', $warn[2]['action']);
        self::assertInstanceOf(DiscardLogger::class, new DiscardLogger());
    }
}
