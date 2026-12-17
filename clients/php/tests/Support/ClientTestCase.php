<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests\Support;

use PHPUnit\Framework\TestCase;
use SignalGate\Oss\Client;
use SignalGate\Oss\Event;

/**
 * The tests' base: a client per test with a capturing logger, and the stubs
 * a test starts, stopped when it ends.
 */
abstract class ClientTestCase extends TestCase
{
    /** The API key of every test client: a short placeholder, never a full-length credential. */
    public const KEY = 'sgk_test-placeholder';

    /** @var list<Stub> */
    private array $stubs = [];
    /** @var list<Client> */
    private array $clients = [];

    protected function tearDown(): void
    {
        foreach ($this->clients as $c) {
            $c->close(0.5);
        }
        $this->clients = [];
        foreach ($this->stubs as $s) {
            $s->stop();
        }
        $this->stubs = [];
    }

    /** @param array<string, mixed> $config */
    protected function stub(array $config): Stub
    {
        $s = Stub::start($config);
        $this->stubs[] = $s;
        return $s;
    }

    /** @param array<string, mixed> ...$answers */
    protected function stubAnswering(array ...$answers): Stub
    {
        return $this->stub(['answers' => $answers]);
    }

    /**
     * A client of $url with a capturing logger and $options (named).
     *
     * @return array{0: Client, 1: CaptureLogger}
     */
    protected function client(string $url, mixed ...$options): array
    {
        $logger = new CaptureLogger();
        $c = new Client($url, $options['apiKey'] ?? self::KEY, ...array_merge(['logger' => $logger],
            array_diff_key($options, ['apiKey' => true])));
        $this->clients[] = $c;
        return [$c, $logger];
    }

    protected static function sampleEvent(mixed ...$more): Event
    {
        return new Event(...array_merge(['userId' => 'u_test', 'ip' => '198.51.100.7', 'method' => 'signup'], $more));
    }

    /** Fail with every error, the client's lines appended. */
    protected static function assertNoErrors(array $errs, ?CaptureLogger $logs = null, string $more = ''): void
    {
        self::assertSame([], $errs, implode("\n", $errs) . ($logs === null ? '' : "\n" . $logs->text()) . $more);
    }

    /**
     * Runs $body as a PHP script in a child process, with Composer's
     * autoloader and the classes the tests' scripts name imported, PHP
     * started with the -d settings $ini and the arguments $args, and stdin
     * closed. Returns its exit code (128 plus the signal that ended it)
     * and its output, stderr with stdout. A child still running after
     * $deadlineS seconds is killed, and the test fails with the child's
     * arguments and its output.
     *
     * @param array<string, string> $ini
     * @param list<string> $args
     * @return array{0: int, 1: string}
     */
    protected static function runChild(string $body, array $ini = [], array $args = [], float $deadlineS = 90.0): array
    {
        $file = sys_get_temp_dir() . '/sgoss-php-child-' . bin2hex(random_bytes(8));
        file_put_contents($file . '.php', '<?php declare(strict_types=1); require '
            . var_export(dirname(__DIR__, 2) . '/vendor/autoload.php', true) . ";\n"
            . 'use SignalGate\Oss\{CheckTimeoutException, Client, DiscardLogger, Event, HttpResponse, NetworkException, '
            . 'PostOptions, Transport};' . "\n" . $body);
        $cmd = [PHP_BINARY];
        foreach ($ini as $k => $v) {
            array_push($cmd, '-d', $k . '=' . $v);
        }
        $who = 'runChild ' . json_encode($args, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        $p = self::procOpenWithoutStdin([...$cmd, $file . '.php', ...$args], [1 => ['file', $file . '.out', 'w'],
            2 => ['redirect', 1]], null, ['NO_PROXY' => '127.0.0.1'] + getenv());
        self::assertIsResource($p, $who . ': proc_open failed');
        try {
            $end = hrtime(true) + (int) ($deadlineS * 1e9);
            // proc_get_status() gives the exit code once, when it first finds the child ended.
            while (($st = proc_get_status($p))['running'] && hrtime(true) < $end) {
                usleep(2000);
            }
            $out = (string) file_get_contents($file . '.out');
            if ($st['running']) {
                self::fail(sprintf("%s: no end in %s s\n--- its output ---\n%s", $who, $deadlineS, $out));
            }
            return [$st['signaled'] ? 128 + $st['termsig'] : $st['exitcode'], $out];
        } finally {
            if (proc_get_status($p)['running']) {
                proc_terminate($p, 9);
            }
            proc_close($p);
            @unlink($file . '.php');
            @unlink($file . '.out');
        }
    }

    /**
     * proc_open() of $command (no shell) for a child that reads nothing: its
     * stdin is a pipe closed at once, so a read finds the end of the input on
     * every platform (Windows has no /dev/null). $descriptors are the
     * others, which name no pipe.
     *
     * @param list<string> $command
     * @param array<int, list<mixed>> $descriptors
     * @param array<string, string>|null $env
     * @return resource|false
     */
    protected static function procOpenWithoutStdin(array $command, array $descriptors, ?string $cwd = null,
        ?array $env = null): mixed
    {
        $p = proc_open($command, [0 => ['pipe', 'r']] + $descriptors, $pipes, $cwd, $env);
        if (is_resource($p)) {
            fclose($pipes[0]);
        }
        return $p;
    }

    /**
     * Runs $command (no shell) to its end, with $env over this process's
     * environment (a command line cannot set a variable on Windows) and stdin
     * closed. Returns its exit code and its output, stderr with stdout.
     *
     * @param list<string> $command
     * @param array<string, string> $env
     * @return array{0: int, 1: string}
     */
    protected static function runCommand(array $command, array $env = []): array
    {
        $out = sys_get_temp_dir() . '/sgoss-php-run-' . bin2hex(random_bytes(8)) . '.out';
        try {
            $p = self::procOpenWithoutStdin($command, [1 => ['file', $out, 'w'], 2 => ['redirect', 1]], null, $env + getenv());
            self::assertIsResource($p, 'proc_open failed: ' . json_encode($command, JSON_UNESCAPED_SLASHES));
            $code = proc_close($p);
            return [$code, (string) file_get_contents($out)];
        } finally {
            @unlink($out);
        }
    }

    /**
     * Whether a child that ran out of memory ended at the error, as the PHP
     * 8.1 builds that carry the end-of-life mitigation of CVE-2026-109618
     * and CVE-2026-109619 do (deb.sury.org's from 8.1.34-9): exit code 1,
     * PHP's "Fatal error: Allowed memory size of" line, and no shutdown
     * function run (no line of the tests' LATER). The queue is lost there.
     */
    protected static function endedAtOutOfMemory(int $code, string $out): bool
    {
        return $code === 1 && str_contains($out, 'Fatal error: Allowed memory size of') && !str_contains($out, 'LATER');
    }

    /** Assert that $fn returns within $ms milliseconds (a time-bound behaviour) and give its result. */
    protected static function within(int $ms, callable $fn): mixed
    {
        $t = hrtime(true);
        $out = $fn();
        $took = (hrtime(true) - $t) / 1e6;
        self::assertLessThan($ms, $took, 'took ' . round($took) . ' ms, want under ' . $ms);
        return $out;
    }
}
