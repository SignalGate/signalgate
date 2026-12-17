<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use SignalGate\Oss\CheckTimeoutException;
use SignalGate\Oss\Client;
use SignalGate\Oss\Constants;
use SignalGate\Oss\Event;
use SignalGate\Oss\HttpTransport;
use SignalGate\Oss\NetworkException;
use SignalGate\Oss\PostOptions;
use SignalGate\Oss\ServerException;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Stub;
use SignalGate\Oss\Tests\Support\StubRequest;

/** The real transport against stubs that misbehave: the one deadline, the cap, redirects, encodings, connections. */
final class HardeningTest extends ClientTestCase
{
    /** @var array<string, string|false> */
    private array $env = [];
    /** Whether a lookup stalls here as the stall tests need, once aLookupStalls() has probed it. */
    private static ?bool $lookupStalls = null;

    protected function tearDown(): void
    {
        foreach ($this->env as $k => $v) {
            putenv($v === false ? $k : $k . '=' . $v);
        }
        $this->env = [];
        parent::tearDown();
    }

    private function setEnv(string $name, string $value): void
    {
        if (!array_key_exists($name, $this->env)) {
            $this->env[$name] = getenv($name);
        }
        putenv($name . '=' . $value);
    }

    /** A check against $url with a $ms timeout fails open with $type within $ms plus 150 ms. */
    private function assertFailsOpenInTime(string $url, int $ms, string $type, ?callable $build = null): void
    {
        [$c, $logs] = $build !== null ? $build() : $this->client($url, checkTimeoutMs: $ms);
        $r = self::within($ms + 150, static fn () => $c->check(self::sampleEvent()));
        self::assertTrue($r->failedOpen, $logs->text());
        self::assertSame([$type], $logs->failedOpenTypes(), $logs->text());
    }

    public function testTheCheckDeadlineCoversASilentServer(): void
    {
        $s = $this->stubAnswering(['hold' => true]);
        $this->assertFailsOpenInTime($s->url, 200, 'TimeoutError');
    }

    public function testTheCheckDeadlineCoversHeadersThatNeverEnd(): void
    {
        $s = $this->stubAnswering(Stub::verdict('allow', null, ['dribble_ms' => 40]));
        $this->assertFailsOpenInTime($s->url, 200, 'TimeoutError');
    }

    /** Headers that arrived and a body that dribbles: the deadline still holds, as the body's own error. */
    public function testTheCheckDeadlineCoversADribblingBody(): void
    {
        $s = $this->stubAnswering(Stub::verdict('allow', null, ['body_dribble_ms' => 40]));
        [$c, $logs] = $this->client($s->url, checkTimeoutMs: 200);
        $r = self::within(350, static fn () => $c->check(self::sampleEvent()));
        self::assertTrue($r->failedOpen);
        self::assertMatchesRegularExpression('/^[0-9a-f-]{36}\z/', (string) $r->requestId, 'the headers had arrived');
        self::assertSame(['TimeoutError'], $logs->failedOpenTypes(), $logs->text());
        $s2 = $this->stubAnswering(Stub::verdict('allow', null, ['head_only' => true]));
        $this->assertFailsOpenInTime($s2->url, 200, 'TimeoutError');
    }

    /** A TLS server that never answers the handshake is cut off at the deadline. */
    public function testTheCheckDeadlineCoversAStalledTlsHandshake(): void
    {
        $s = $this->stubAnswering(['hold' => true]);
        $this->assertFailsOpenInTime('https://127.0.0.1:' . $s->port, 200, 'TimeoutError');
    }

    /** A proxy that never answers is cut off at the deadline (libcurl reads http_proxy itself). */
    public function testTheCheckDeadlineCoversAStalledProxy(): void
    {
        $proxy = $this->stubAnswering(['hold' => true]);
        $this->setEnv('http_proxy', $proxy->url);
        $this->assertFailsOpenInTime('http://192.0.2.1:9', 200, 'TimeoutError');
        self::assertSame('http://192.0.2.1:9/v1/check', $proxy->requests()[0]->path);
    }

    /**
     * The proxy variables are libcurl's: http_proxy (lower case only, since a
     * CGI request's Proxy header becomes HTTP_PROXY) for an http server,
     * NO_PROXY to go direct. Windows does not tell HTTP_PROXY from
     * http_proxy, so there HTTP_PROXY is used too, except in a CGI request
     * (REQUEST_METHOD in the process's environment), where an http server is
     * reached with no proxy.
     */
    public function testTheProxyOfTheEnvironmentIsUsed(): void
    {
        $proxy = $this->stubAnswering(Stub::verdict('block'));
        $this->setEnv('http_proxy', $proxy->url);
        [$c] = $this->client('http://signalgate.test:8080/sg');
        self::assertTrue($c->check(self::sampleEvent())->isBlock());
        self::assertSame('http://signalgate.test:8080/sg/v1/check', $proxy->requests()[0]->path);
        self::assertSame('Bearer ' . self::KEY, $proxy->requests()[0]->header('Authorization'));
        $this->setEnv('NO_PROXY', 'signalgate.test');
        [$c] = $this->client('http://signalgate.test:8080/sg', checkTimeoutMs: 2000);
        self::assertTrue($c->check(self::sampleEvent())->failedOpen, 'NO_PROXY goes direct, to a name that does not resolve');
        self::assertSame(1, $proxy->count());
        $this->setEnv('NO_PROXY', '127.0.0.1,localhost');
        putenv('http_proxy');
        $this->setEnv('HTTP_PROXY', $proxy->url);
        [$c] = $this->client('http://signalgate.test:8080/sg', checkTimeoutMs: 2000);
        if (PHP_OS_FAMILY !== 'Windows') {
            self::assertTrue($c->check(self::sampleEvent())->failedOpen, 'HTTP_PROXY in upper case is not used');
            self::assertSame(1, $proxy->count());
            return;
        }
        self::assertTrue($c->check(self::sampleEvent())->isBlock(), 'on Windows HTTP_PROXY is http_proxy, and is used');
        self::assertSame(2, $proxy->count());
        $this->setEnv('REQUEST_METHOD', 'POST');
        [$c] = $this->client('http://signalgate.test:8080/sg', checkTimeoutMs: 2000);
        self::assertTrue($c->check(self::sampleEvent())->failedOpen,
            'in a CGI request on Windows no proxy is used: direct, to a name that does not resolve');
        self::assertSame(2, $proxy->count());
    }

    /**
     * Only on Windows, in a CGI request (REQUEST_METHOD in the process's own
     * environment) and for an http:// URL does an attempt ignore the proxy
     * variables: there a request's Proxy header becomes HTTP_PROXY, which
     * Windows does not tell from http_proxy.
     */
    public function testTheProxyVariablesAreIgnoredOnlyInACgiRequestOnWindowsOverHttp(): void
    {
        foreach ([
            ['Windows', true, 'http://signalgate.test:8080/v1/check', true],
            ['Windows', true, 'HTTP://signalgate.test/v1/log', true],
            ['Windows', true, 'https://signalgate.test/v1/check', false],
            ['Windows', false, 'http://signalgate.test:8080/v1/check', false],
            ['Linux', true, 'http://signalgate.test:8080/v1/check', false],
            ['Darwin', true, 'http://signalgate.test:8080/v1/check', false],
            ['BSD', true, 'http://signalgate.test:8080/v1/check', false],
        ] as [$os, $cgi, $url, $want]) {
            self::assertSame($want, HttpTransport::proxyEnvironmentIgnored($os, $cgi, $url),
                $os . ($cgi ? ', a CGI request, ' : ', no CGI request, ') . $url);
        }
    }

    /** Each log attempt has its own deadline, which covers the body; close() is bounded too. */
    public function testTheLogDeadlineCoversTheBody(): void
    {
        $s = $this->stubAnswering(Stub::accepted(['body_dribble_ms' => 100]));
        [$c] = $this->client($s->url, logTimeoutMs: 150, logMaxRetries: 1, logRetryBaseMs: 1);
        $c->log(self::sampleEvent());
        self::within(800, static fn () => $c->close(2.0));
        self::assertSame([1, []], [$s->count(), $c->metrics()->snapshotFlat()],
            'a 2xx whose body does not arrive in time is sent once: the log path never reads a 2xx body');
        $s = $this->stubAnswering(['hold' => true]);
        [$c] = $this->client($s->url, logTimeoutMs: 150, logMaxRetries: 1, logRetryBaseMs: 1);
        $c->log(self::sampleEvent());
        self::within(800, static fn () => $c->close(2.0));
        self::assertSame(['log_dropped_total{reason="retry_exhausted"}' => 1], $c->metrics()->snapshotFlat());
        self::assertTrue($s->waitFor(2, 5.0), 'two attempts');
        self::assertSame(2, $s->count());
    }

    /** A redirect is never followed: nothing reaches its Location, and the key goes nowhere else. */
    public function testARedirectIsNeverFollowed(): void
    {
        $other = $this->stubAnswering(Stub::verdict('allow'));
        foreach ([301, 302, 303, 307, 308] as $status) {
            $s = $this->stubAnswering(Stub::answer($status, ['Location' => $other->url . '/v1/check'], ''));
            [$c] = $this->client($s->url);
            try {
                $c->check(self::sampleEvent());
                self::fail('followed');
            } catch (ServerException $e) {
                self::assertSame(['REDIRECT_REFUSED', Constants::BASE_URL_HINT], [$e->errorCode, $e->hint]);
            }
            $c->log(self::sampleEvent());
            $c->close();
            self::assertSame(2, $s->count());
            self::assertSame(1, $c->metrics()->get('log_dropped_total', ['reason' => 'rejected']));
        }
        self::assertSame(0, $other->count());
    }

    /** A compressed answer is never inflated: identity is asked for, and a gzip body is malformed. */
    public function testACompressedAnswerIsNotInflated(): void
    {
        $verdict = (string) json_encode(['ok' => true, 'data' => ['check_id' => Stub::CHECK_ID, 'action' => 'block']]);
        $s = $this->stubAnswering(Stub::answer(200, ['Content-Encoding' => 'gzip', 'Content-Type' => 'application/json'],
            (string) gzencode($verdict)));
        [$c, $logs] = $this->client($s->url);
        $r = $c->check(self::sampleEvent());
        self::assertSame([true, 'allow'], [$r->failedOpen, $r->action]);
        self::assertSame(['MalformedResponse'], $logs->failedOpenTypes(), $logs->text());
        self::assertSame('identity', $s->requests()[0]->header('Accept-Encoding'));
    }

    /** An answer far over the cap is cut at 64 KiB + 1 and is malformed (2xx) or has no code (4xx), quickly. */
    public function testAnEndlessAnswerIsCutAtTheCap(): void
    {
        $huge = str_repeat('x', 8 * 1024 * 1024);
        $s = $this->stubAnswering(Stub::answer(200, ['Content-Type' => 'application/json'], '{"data":' . $huge . '}'));
        [$c, $logs] = $this->client($s->url);
        self::assertTrue(self::within(1500, static fn () => $c->check(self::sampleEvent()))->failedOpen);
        self::assertSame(['MalformedResponse'], $logs->failedOpenTypes(), $logs->text());
        $s = $this->stubAnswering(Stub::answer(422, ['X-Request-Id' => 'rq'], '{"ok":false,"error":{"code":"X","message":"'
            . substr($huge, 0, 70000) . '"}}'));
        [$c] = $this->client($s->url);
        try {
            $c->check(self::sampleEvent());
            self::fail('no exception');
        } catch (ServerException $e) {
            self::assertSame([422, '', 'rq'], [$e->statusCode, $e->errorCode, $e->requestId]);
        }
    }

    /** A 4xx whose body does not arrive in time is still a refusal, with no code. */
    public function testADribbling4xxIsARefusalWithNoCode(): void
    {
        $s = $this->stubAnswering(Stub::error(401, 'UNAUTHORIZED', 'no', ['body_dribble_ms' => 50]));
        [$c] = $this->client($s->url, checkTimeoutMs: 200);
        try {
            self::within(350, static fn () => $c->check(self::sampleEvent()));
            self::fail('no exception');
        } catch (ServerException $e) {
            self::assertSame([401, '', Constants::BASE_URL_HINT], [$e->statusCode, $e->errorCode, $e->hint]);
        }
    }

    /**
     * A refused connection and a name that does not resolve are NetworkErrors
     * that name only the origin; with failOpen on, a refused connection fails
     * open, counted once.
     */
    public function testNoConnectionIsANetworkError(): void
    {
        foreach ([Stub::closedPortUrl() . '/secret-prefix', 'http://name-that-does-not-resolve.invalid:8080/secret-prefix'] as $url) {
            [$c] = $this->client($url, failOpen: false, checkTimeoutMs: 2000);
            try {
                $c->check(self::sampleEvent());
                self::fail('no exception');
            } catch (NetworkException $e) {
                self::assertMatchesRegularExpression('~^network error calling http://[a-z0-9.-]+:[0-9]+: .+ \(curl error [0-9]+\)$~',
                    $e->getMessage());
                self::assertStringNotContainsString('secret-prefix', $e->getMessage());
            }
        }
        [$c, $logs] = $this->client(Stub::closedPortUrl(), failOpen: true, checkTimeoutMs: 2000);
        $r = $c->check(self::sampleEvent());
        self::assertSame(['allow', true, false, null, null], [$r->action, $r->failedOpen, $r->isBlock(), $r->checkId, $r->requestId]);
        self::assertSame(1, $c->metrics()->get('check_failed_open_total'));
        self::assertSame(['NetworkError'], $logs->failedOpenTypes(), $logs->text());
    }

    /**
     * One attempt per check: against a server that closes a kept-alive
     * connection when the next request comes, each check is one request on a
     * connection of its own, with a fresh X-Request-Id (libcurl would
     * otherwise resend the request, with the same id, on a new connection).
     */
    public function testOneAttemptPerCheckWhenTheServerClosesIdleConnections(): void
    {
        $s = $this->stubAnswering(Stub::verdict('block', null, ['keep_alive_then_close' => true]));
        [$c] = $this->client($s->url);
        for ($i = 0; $i < 5; $i++) {
            self::assertTrue($c->check(self::sampleEvent())->isBlock());
        }
        $reqs = $s->requests();
        self::assertCount(5, $reqs);
        self::assertCount(5, array_unique(array_map(static fn (StubRequest $r): int => $r->conn, $reqs)));
        self::assertCount(5, array_unique(array_map(static fn (StubRequest $r): ?string => $r->header('X-Request-Id'), $reqs)));
    }

    /**
     * A log reuses a kept-alive connection, and libcurl sends it again, with
     * the same X-Request-Id, on a new connection when the one it reused
     * turns out closed before any answer: against a server that closes a
     * kept-alive connection when the next request comes, the second log is
     * recorded twice under one id, its second copy on a connection of its
     * own, and the client sees one attempt answered, nothing dropped.
     */
    public function testALogResentOnAClosedConnectionIsAnsweredOnce(): void
    {
        $s = $this->stubAnswering(Stub::accepted(['keep_alive_then_close' => true]));
        [$c, $logs] = $this->client($s->url);
        $c->log(self::sampleEvent());
        $c->log(self::sampleEvent());
        $c->close(5.0);
        self::assertSame([], $c->metrics()->snapshotFlat(), $logs->text());
        self::assertSame([], array_filter($logs->lines, static fn (array $l): bool => str_contains($l[1], 'log attempt failed')),
            'one attempt each');
        $reqs = $s->requests();
        self::assertCount(3, $reqs);
        [$first, $reused, $resent] = $reqs;
        self::assertSame($first->conn, $reused->conn, 'the second log reused the first one\'s connection');
        self::assertSame($reused->header('X-Request-Id'), $resent->header('X-Request-Id'));
        self::assertNotSame($first->header('X-Request-Id'), $reused->header('X-Request-Id'));
        self::assertNotSame($reused->conn, $resent->conn, 'the resent copy went on a new connection');
        self::assertSame($reused->body, $resent->body);
    }

    /** A queue of logs reuses connections: twenty events use at most LOG_CONCURRENCY of them, one request each. */
    public function testAQueueOfLogsUsesAtMostTheConcurrencyInConnections(): void
    {
        $s = $this->stubAnswering(Stub::accepted());
        [$c, $logs] = $this->client($s->url);
        for ($i = 0; $i < 20; $i++) {
            $c->log(self::sampleEvent());
        }
        $c->close(5.0);
        self::assertSame([], $c->metrics()->snapshotFlat(), $logs->text());
        $reqs = $s->requests();
        self::assertCount(20, $reqs);
        self::assertCount(20, array_unique(array_map(static fn (StubRequest $r): ?string => $r->header('X-Request-Id'), $reqs)));
        self::assertLessThanOrEqual(Constants::LOG_CONCURRENCY,
            count(array_unique(array_map(static fn (StubRequest $r): int => $r->conn, $reqs))));
    }

    /**
     * A client's deliveries keep their connections for the next ones, up to
     * LOG_CONCURRENCY, whether an attempt ran alone or in the curl_multi
     * loop. A delivery of twenty logs opens at most LOG_CONCURRENCY
     * connections. Rounds of up to LOG_CONCURRENCY logs then go one after
     * another on kept connections and open none; when such an attempt alone
     * ends, the pool keeps all LOG_CONCURRENCY (libcurl's default limit of
     * five would close the others). A second delivery of twenty opens one
     * connection by itself, then sends the rest side by side on the pool:
     * LOG_CONCURRENCY + 1 connections at most over the whole test (with the
     * pool cut to five, it opens three more).
     */
    public function testRoundsOfLogsKeepTheirConnectionsBetweenDeliveries(): void
    {
        $s = $this->stubAnswering(Stub::accepted());
        [$c, $logs] = $this->client($s->url);
        $connections = static fn (): int => count(array_unique(array_map(static fn (StubRequest $r): int => $r->conn,
            $s->requests())));
        $deliver = static function (int $n) use ($c): void {
            for ($i = 0; $i < $n; $i++) {
                $c->log(self::sampleEvent());
            }
            $c->flush(5.0);
        };
        $deliver(20);
        $first = $connections();
        self::assertLessThanOrEqual(Constants::LOG_CONCURRENCY, $first, 'the first delivery');
        foreach ([3, 3, Constants::LOG_CONCURRENCY] as $n) {
            $deliver($n);
        }
        self::assertSame($first, $connections(), 'rounds of up to LOG_CONCURRENCY logs open no connection');
        $deliver(20);
        self::assertGreaterThan($first, $connections(),
            'a delivery of more than LOG_CONCURRENCY logs on a kept connection opens one so the rest go side by side');
        self::assertSame([], $c->metrics()->snapshotFlat(), $logs->text());
        self::assertCount(46 + Constants::LOG_CONCURRENCY, $s->requests());
        self::assertLessThanOrEqual(Constants::LOG_CONCURRENCY + 1, $connections(), 'the connections of all the deliveries');
    }

    /**
     * On PHP 8.5 and later, in the CLI or where pcntl is not loaded, the
     * process's transports share their log connections (the persistent
     * share, kept across a php-fpm worker's requests): a second client's
     * log goes on the connection the first client's log left. Elsewhere,
     * and before 8.5, each transport has connections of its own.
     */
    public function testClientsOfOneProcessShareLogConnectionsOnPhp85(): void
    {
        $s = $this->stubAnswering(Stub::accepted());
        foreach ([0, 1] as $_) {
            [$c, $logs] = $this->client($s->url);
            $c->log(self::sampleEvent());
            $c->close(5.0);
            self::assertSame([], $c->metrics()->snapshotFlat(), $logs->text());
        }
        $reqs = $s->requests();
        self::assertCount(2, $reqs);
        self::assertSame(HttpTransport::persistentShareSafe(PHP_SAPI, function_exists('curl_share_init_persistent'),
            function_exists('pcntl_fork')) ? 1 : 2,
            count(array_unique(array_map(static fn (StubRequest $r): int => $r->conn, $reqs))), 'the connections of two clients');
    }

    /**
     * The process's persistent share is used only where the pid that keeps
     * a forked child off it outlives each request: in the CLI, whose statics
     * last the whole process, or where pcntl_fork does not exist, so no
     * child is forked. php-fpm, mod_php and php -S with pcntl reset the
     * statics at each request's end while the share stays, and use a share
     * per transport, as PHP before 8.5 does.
     */
    public function testThePersistentShareIsUsedOnlyWhereNoChildCanTakeIt(): void
    {
        foreach ([
            ['cli', true, true, true],
            ['cli', true, false, true],
            ['fpm-fcgi', true, false, true],
            ['apache2handler', true, false, true],
            ['fpm-fcgi', true, true, false],
            ['apache2handler', true, true, false],
            ['cli-server', true, true, false],
            ['cli-server', true, false, true],
            ['cli', false, true, false],
            ['cli', false, false, false],
            ['fpm-fcgi', false, false, false],
        ] as [$sapi, $persistent, $fork, $want]) {
            self::assertSame($want, HttpTransport::persistentShareSafe($sapi, $persistent, $fork),
                $sapi . ($persistent ? ', persistent share' : ', no persistent share') . ($fork ? ', pcntl_fork' : ', no pcntl_fork'));
        }
    }

    /**
     * The fork guard where a web SAPI runs it: php -S with pcntl, whose
     * statics end with each request. A first request logs through a client
     * and flushes; a second forks before any check or log, its child logs
     * through a client of its own and ends, then the parent logs. The
     * child's log goes on a connection of its own, none of the parent's: a
     * persistent share kept from the first request would have given the
     * child the connection that request left. The test skips without
     * pcntl_fork and posix_kill (the child ends with SIGKILL, so it never
     * goes on to serve php -S's requests).
     */
    public function testAChildForkedInAWebRequestLogsOnAConnectionOfItsOwn(): void
    {
        foreach (['pcntl_fork', 'posix_kill'] as $f) {
            if (!function_exists($f)) {
                self::markTestSkipped('needs ext-pcntl and ext-posix');
            }
        }
        $s = $this->stubAnswering(Stub::accepted());
        $dir = sys_get_temp_dir() . '/sgoss-php-web-' . bin2hex(random_bytes(4));
        mkdir($dir);
        file_put_contents($dir . '/index.php', '<?php declare(strict_types=1); require '
            . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ";\n\$url = " . var_export($s->url, true)
            . ";\n\$dir = " . var_export($dir, true) . ";\n" . <<<'PHP'
            use SignalGate\Oss\{Client, DiscardLogger, Event};

            echo PHP_SAPI, function_exists('pcntl_fork') ? ' with pcntl_fork' : ' without pcntl_fork', "\n";
            if (($_GET['step'] ?? '') === 'up') {
                return;
            }
            if (($_GET['step'] ?? '') === '1') {
                $c = new Client($url, 'sgk_test-placeholder', logger: new DiscardLogger());
                $c->log(new Event('u_request_1', '198.51.100.7', 'signup'));
                $c->flush(2.0);
                echo 'request 1 ', json_encode($c->metrics()->snapshotFlat()), "\n";
                return;
            }
            $pid = pcntl_fork();
            if ($pid < 0) {
                echo "fork failed\n";
                return;
            }
            if ($pid === 0) {
                $c = new Client($url, 'sgk_test-placeholder', logger: new DiscardLogger());
                $c->log(new Event('u_child', '198.51.100.7', 'signup'));
                $c->close(2.0);
                file_put_contents($dir . '/child.txt', json_encode($c->metrics()->snapshotFlat()));
                posix_kill(posix_getpid(), SIGKILL);
            }
            pcntl_waitpid($pid, $status);
            $c = new Client($url, 'sgk_test-placeholder', logger: new DiscardLogger());
            $c->log(new Event('u_request_2', '198.51.100.7', 'signup'));
            $c->close(2.0);
            echo 'request 2 ', json_encode($c->metrics()->snapshotFlat()), ' child ',
                pcntl_wifsignaled($status) ? 'killed by signal ' . pcntl_wtermsig($status) : 'status ' . $status, "\n";
            PHP);
        $env = array_filter(getenv(), static fn (string $k): bool => stripos($k, 'proxy') === false
            && $k !== 'PHP_CLI_SERVER_WORKERS', ARRAY_FILTER_USE_KEY);
        $server = null;
        try {
            // A port drawn and released at once, so the test knows where
            // php -S listens; another one when php -S could not take it.
            $probe = stream_context_create(['http' => ['timeout' => 1]]);
            for ($try = 1; $server === null; $try++) {
                $base = Stub::closedPortUrl();
                $p = self::procOpenWithoutStdin([PHP_BINARY, '-S', substr($base, strlen('http://')), '-t', $dir],
                    [1 => ['file', $dir . '/server.txt', 'w'], 2 => ['redirect', 1]], $dir, $env);
                self::assertIsResource($p);
                $end = hrtime(true) + 10_000_000_000;
                while (hrtime(true) < $end && proc_get_status($p)['running']) {
                    if (str_starts_with((string) @file_get_contents($base . '/index.php?step=up', false, $probe), 'cli-server')) {
                        $server = $p;
                        break;
                    }
                    usleep(10_000);
                }
                if ($server === null) {
                    proc_terminate($p);
                    proc_close($p);
                    self::assertLessThan(3, $try, 'php -S did not start: ' . file_get_contents($dir . '/server.txt'));
                }
            }
            $ctx = stream_context_create(['http' => ['timeout' => 30, 'ignore_errors' => true]]);
            $first = (string) @file_get_contents($base . '/index.php?step=1', false, $ctx);
            $second = (string) @file_get_contents($base . '/index.php?step=2', false, $ctx);
            $child = @file_get_contents($dir . '/child.txt');
            $why = "request 1: " . $first . "\nrequest 2: " . $second . "\nchild: " . var_export($child, true) . "\nphp -S: "
                . file_get_contents($dir . '/server.txt') . $s->stderr();
        } finally {
            if ($server !== null) {
                proc_terminate($server);
                proc_close($server);
            }
            foreach (glob($dir . '/*') ?: [] as $f) {
                unlink($f);
            }
            rmdir($dir);
        }
        self::assertStringContainsString("cli-server with pcntl_fork\nrequest 1 []", $first, $why);
        self::assertStringContainsString('request 2 [] child killed by signal ' . SIGKILL, $second, $why);
        self::assertSame('[]', $child, $why);
        $reqs = $s->requests();
        self::assertCount(3, $reqs, $why);
        $conn = [];
        foreach ($reqs as $r) {
            $conn[json_decode($r->body, true)['user_id']] = $r->conn;
        }
        ksort($conn);
        self::assertSame(['u_child', 'u_request_1', 'u_request_2'], array_keys($conn), $why);
        self::assertNotContains($conn['u_child'], [$conn['u_request_1'], $conn['u_request_2']],
            'the child logged on a connection of its own: ' . json_encode($conn) . "\n" . $why);
    }

    /** A check neither takes the connection a log left nor leaves its own: the log after it reuses the log's. */
    public function testACheckKeepsOutOfTheLogConnections(): void
    {
        $s = $this->stubAnswering(Stub::verdict('allow'));
        [$c, $logs] = $this->client($s->url);
        $c->log(self::sampleEvent());
        $c->flush(5.0);
        self::assertFalse($c->check(self::sampleEvent())->failedOpen, $logs->text());
        $c->log(self::sampleEvent());
        $c->flush(5.0);
        self::assertSame([], $c->metrics()->snapshotFlat(), $logs->text());
        $reqs = $s->requests();
        self::assertSame(['/v1/log', '/v1/check', '/v1/log'], array_map(static fn (StubRequest $r): string => $r->path, $reqs));
        [$log1, $check, $log2] = $reqs;
        self::assertNotSame($log1->conn, $check->conn, 'the check opened a connection of its own');
        self::assertSame($log1->conn, $log2->conn, 'the second log reused the first one\'s connection');
    }

    /** The headers of every request: the fixture's, plus Accept, identity and no 100-continue wait. */
    public function testTheRequestHeaders(): void
    {
        $s = $this->stubAnswering(Stub::verdict('allow'));
        [$c] = $this->client($s->url);
        $c->check(self::sampleEvent(envelope: 'sgo1.' . str_repeat('A', 40000)));
        $r = $s->requests()[0];
        self::assertSame('application/json', $r->header('Accept'));
        self::assertSame('identity', $r->header('Accept-Encoding'));
        self::assertSame('application/json', $r->header('Content-Type'));
        self::assertNull($r->header('Expect'));
        self::assertNull($r->header('Cookie'));
        self::assertMatchesRegularExpression('~^' . preg_quote(Constants::SDK_NAME . '/' . Constants::SDK_VERSION, '~')
            . ' \(php/[0-9]+\.[0-9]+\.[0-9][^ ;()]*; [a-z]+\)\z~', (string) $r->header('User-Agent'));
        self::assertSame(Constants::userAgent(), $r->header('User-Agent'));
    }

    /** An answer framed by the connection's end (HTTP/1.0, no Content-Length) is read. */
    public function testACloseFramedAnswerIsRead(): void
    {
        $s = $this->stubAnswering(Stub::verdict('block', null, ['no_length' => true, 'version' => 'HTTP/1.0']));
        [$c] = $this->client($s->url);
        self::assertTrue($c->check(self::sampleEvent())->isBlock());
    }

    /**
     * A name whose IPv6 address drops every SYN is reached over IPv4: the
     * other family starts 300 ms in, within the one deadline. The test skips
     * on a host that cannot listen on ::1. The dropping path is a full accept
     * queue, so it also skips on a host where libcurl's connect to one does
     * not stay pending (see aFullAcceptQueueLeavesAConnectPending()).
     */
    public function testANameWhoseIPv6PathDropsPacketsIsReachedOverIPv4(): void
    {
        if (!self::canListenOnTheIPv6Loopback()) {
            self::markTestSkipped('needs the IPv6 loopback ::1');
        }
        if (!self::aFullAcceptQueueLeavesAConnectPending()) {
            self::markTestSkipped('needs a host that leaves a connect to a full loopback accept queue pending; this one resets it');
        }
        for ($try = 0; ; $try++) {
            $s = $this->stub(['answers' => [Stub::verdict('block')]]);
            $hole = self::blackhole($s->port);
            if ($hole !== null || $try >= 4) {
                break;
            }
        }
        self::assertNotNull($hole, 'no port free on both 127.0.0.1 and ::1');
        $t = new HttpTransport(self::KEY, Constants::userAgent());
        (new \ReflectionProperty(HttpTransport::class, 'extra'))->setValue($t,
            [CURLOPT_RESOLVE => ['dual.test:' . $s->port . ':[::1],127.0.0.1']]);
        [$c] = $this->client('http://dual.test:' . $s->port, transport: $t, checkTimeoutMs: 1500);
        $start = hrtime(true);
        self::assertTrue($c->check(self::sampleEvent())->isBlock());
        $ms = (hrtime(true) - $start) / 1e6;
        self::assertGreaterThanOrEqual(250, $ms, 'the IPv4 attempt waited for the first family');
        self::assertLessThan(1000, $ms);
        [$c] = $this->client('http://dual.test:' . $s->port, transport: $t, checkTimeoutMs: 1500);
        $c->log(self::sampleEvent());
        $c->close(3.0);
        self::assertSame([2, '/v1/log', []], [$s->count(), $s->requests()[1]->path, $c->metrics()->snapshotFlat()]);
        $resp = $t->post('http://dual.test:' . $s->port . '/v1/check', '{}', new PostOptions('rid-1', 1500));
        self::assertSame(200, $resp->statusCode);
        foreach ($hole as $h) {
            fclose($h);
        }
    }

    /**
     * An IPv6-only listener on [::1]:$port whose accept queue is full, so it
     * drops the SYN of every new connect; null when it cannot be made.
     *
     * @return list<resource>|null the listener and its fillers
     */
    private static function blackhole(int $port): ?array
    {
        $ctx = stream_context_create(['socket' => ['backlog' => 1, 'ipv6_v6only' => true]]);
        $l = @stream_socket_server('tcp://[::1]:' . $port, $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
        if ($l === false) {
            return null;
        }
        $held = [$l];
        for ($i = 0; $i < 64; $i++) {
            $c = @stream_socket_client('tcp://[::1]:' . $port, $errno, $errstr, 0.1);
            if ($c === false) {
                return $held;
            }
            $held[] = $c;
        }
        return null;
    }

    /** Whether this host can listen on its IPv6 loopback address ::1. */
    private static function canListenOnTheIPv6Loopback(): bool
    {
        $l = @stream_socket_server('tcp://[::1]:0', $errno, $errstr);
        if ($l === false) {
            return false;
        }
        fclose($l);
        return true;
    }

    /**
     * Whether libcurl's connect to a full loopback accept queue stays
     * pending, as the test needs, probed on a listener of its own made as
     * blackhole() makes one: connects of 100 ms each fill its queue until one
     * fails. One that failed within 50 ms was reset, and a queue that takes
     * 64 connects leaves none pending either. Otherwise libcurl's own connect
     * to the full queue, the path the client takes, must still be pending at
     * its 350 ms timeout, past the 300 ms after which the other family
     * starts: on Windows Server 2025 a PHP stream's connect stayed pending
     * there while libcurl's failed at once. True when no listener on [::1]
     * can be made, which the test reports itself.
     */
    private static function aFullAcceptQueueLeavesAConnectPending(): bool
    {
        $ctx = stream_context_create(['socket' => ['backlog' => 1, 'ipv6_v6only' => true]]);
        $l = @stream_socket_server('tcp://[::1]:0', $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
        if ($l === false) {
            return true;
        }
        $name = (string) stream_socket_get_name($l, false);
        $port = substr($name, strrpos($name, ':') + 1);
        $held = [$l];
        try {
            for ($i = 0; $i < 64; $i++) {
                $t = hrtime(true);
                $c = @stream_socket_client('tcp://[::1]:' . $port, $errno, $errstr, 0.1);
                if ($c === false) {
                    if (hrtime(true) - $t < 50_000_000) {
                        return false;
                    }
                    $curl = curl_init('http://[::1]:' . $port . '/');
                    curl_setopt_array($curl, [CURLOPT_CONNECT_ONLY => true, CURLOPT_CONNECTTIMEOUT_MS => 350,
                        CURLOPT_NOSIGNAL => true, CURLOPT_PROXY => '']);
                    curl_exec($curl);
                    return curl_errno($curl) === CURLE_OPERATION_TIMEDOUT;
                }
                $held[] = $c;
            }
            return false;
        } finally {
            foreach ($held as $h) {
                fclose($h);
            }
        }
    }

    /**
     * A name whose lookup stalls (a system resolver that does not answer)
     * is bounded by the deadline: check() fails open as a TimeoutError
     * within its timeout, flush() and close() return within theirs, and the
     * script ends at once, each lookup being left to end on its own thread
     * (CURLOPT_QUICK_EXIT, PHP 8.3 and later). The stall is the system's
     * own: on macOS a .local name, which mDNS gives up on after about 5 s;
     * on Linux a name without a dot and HOSTALIASES naming a FIFO nobody
     * writes, which glibc's resolver opens and waits on. It runs in a child
     * process, which the test releases from the stall once the bounds have
     * passed. On PHP 8.1 and 8.2, which cannot set CURLOPT_QUICK_EXIT and so
     * wait for the lookup (the documented gap), only the outcomes are held.
     * The child turns the stall on once its client is built (see
     * runStalled()), and the failure message carries the client's lines (a
     * failed check's DEBUG line has its error and its error_type). The test
     * skips on a host where a lookup made that way does not stall (see
     * aLookupStalls()).
     */
    public function testANameWhoseLookupStallsIsBoundedByTheDeadline(): void
    {
        if (!self::aLookupStalls()) {
            self::markTestSkipped('needs a system resolver the test can stall: mDNS on macOS, one that reads HOSTALIASES elsewhere');
        }
        [$r, $took, $released, , $why] = self::runStalled(self::LINES_LOGGER . <<<'PHP'
            $c = new Client('http://' . $argv[1] . ':8080', 'sgk_test-placeholder', checkTimeoutMs: 300, logTimeoutMs: 300,
                logger: $logger);
            $e = new Event('u_stall', '198.51.100.7', 'signup');
            sgoss_stall();
            $out = [];
            $t = hrtime(true);
            $out['failed_open'] = $c->check($e)->failedOpen;
            $out['check_ms'] = (hrtime(true) - $t) / 1e6;
            $c->log($e);
            $t = hrtime(true);
            $c->flush(0.5);
            $out['flush_ms'] = (hrtime(true) - $t) / 1e6;
            $c->log($e);
            $t = hrtime(true);
            $c->close(0.5);
            $out['close_ms'] = (hrtime(true) - $t) / 1e6;
            $out['metrics'] = $c->metrics()->snapshotFlat();
            $out['log'] = $logger->lines;
            echo json_encode($out), "\n";
            PHP, 4000);
        self::assertIsArray($r, $why);
        $m = $r['metrics'];
        self::assertTrue($r['failed_open'], $why);
        self::assertCount(1, preg_grep('/^debug signalgate-oss: check failed open .* error_type=TimeoutError /', $r['log']),
            'the lookup still ran at the deadline: ' . $why);
        self::assertSame(2, ($m['log_dropped_total{reason="closed"}'] ?? 0) + ($m['log_dropped_total{reason="retry_exhausted"}'] ?? 0),
            $why);
        if (!defined('CURLOPT_QUICK_EXIT')) {
            return;
        }
        self::assertLessThan(450, $r['check_ms'], $why);
        self::assertLessThan(650, $r['flush_ms'], $why);
        self::assertLessThan(650, $r['close_ms'], $why);
        self::assertLessThan(3000, $took, 'the script ends at once: ' . $why);
        self::assertSame(0, $released, $why);
    }

    /**
     * A delivery whose first, lone attempt has its lookup cut off by the
     * attempt's timeout makes no attempt after its deadline. On PHP 8.1 and
     * 8.2, which cannot set CURLOPT_QUICK_EXIT, that attempt waits for the
     * lookup (libcurl 8.14.1 waits inside curl_exec; the delivery also
     * releases the attempt before it reads the deadline, for a libcurl that
     * would wait in the release): close(0.5) holds that one attempt, and
     * once the stall is released, past the deadline, it ends without
     * another. Where CURLOPT_QUICK_EXIT is set, close() returns within its
     * deadline, the attempts back to back, and the script ends at once. The
     * lookups stall as in the test above, and the test skips where they do
     * not; it releases them 2.5 s after the child starts, which must come
     * after close()'s deadline.
     */
    public function testALookupCutOffInTheFirstLogAttemptLeavesNoAttemptAfterTheDeadline(): void
    {
        if (!self::aLookupStalls()) {
            self::markTestSkipped('needs a system resolver the test can stall: mDNS on macOS, one that reads HOSTALIASES elsewhere');
        }
        [$r, $took, $released, $firstRelease, $why] = self::runStalled(self::LINES_LOGGER . <<<'PHP'
            $c = new Client('http://' . $argv[1] . ':8080', 'sgk_test-placeholder', logTimeoutMs: 100, logRetryBaseMs: 0,
                logger: $logger);
            sgoss_stall();
            $c->log(new Event('u_stall', '198.51.100.7', 'signup'));
            $out = ['close_start' => hrtime(true)];
            $c->close(0.5);
            $out['close_end'] = hrtime(true);
            $out['close_ms'] = ($out['close_end'] - $out['close_start']) / 1e6;
            $out['metrics'] = $c->metrics()->snapshotFlat();
            $out['log'] = $logger->lines;
            echo json_encode($out), "\n";
            PHP, 2500);
        self::assertIsArray($r, $why);
        $m = $r['metrics'];
        self::assertSame(1, ($m['log_dropped_total{reason="closed"}'] ?? 0) + ($m['log_dropped_total{reason="retry_exhausted"}'] ?? 0),
            $why);
        // Each failed attempt with a retry left writes this DEBUG line.
        $failed = count(preg_grep('/^debug signalgate-oss: log attempt failed; retrying /', $r['log']));
        if (!defined('CURLOPT_QUICK_EXIT')) {
            if ($firstRelease !== null) {
                self::assertGreaterThan(500.0, ($firstRelease - $r['close_start']) / 1e6, 'released before the deadline: ' . $why);
                self::assertLessThan(3000.0, ($r['close_end'] - $firstRelease) / 1e6, $why);
            }
            self::assertSame([1, 1], [$failed, $m['log_dropped_total{reason="closed"}'] ?? 0], 'an attempt after the deadline: '
                . $why);
            return;
        }
        self::assertGreaterThanOrEqual(1, $failed, $why);
        self::assertLessThan(650, $r['close_ms'], $why);
        self::assertLessThan(2500, $took, 'the script ends at once: ' . $why);
        self::assertSame(0, $released, $why);
    }

    /**
     * An attempt that reuses a kept-alive connection looks no name up, so a
     * delivery leaves its one-at-a-time attempts for its curl_multi loop
     * only once one of them has opened a connection. Here the server's name
     * leaves the DNS cache while the client keeps a connection to it (the
     * name is given by a CURLOPT_RESOLVE entry that expires after
     * CURLOPT_DNS_CACHE_TIMEOUT's 1 s, standing in for libcurl's 60 s), and
     * its lookups then stall as in the tests above. A flush of three logs
     * sends all three on the kept connection, one after another, and
     * returns at once: no attempt in a curl_multi loop looked the name up,
     * whose release would have waited for the stalled lookup past the
     * flush's deadline. The test skips where lookups do not stall, and on a
     * libcurl before 7.75, whose CURLOPT_RESOLVE entries never expire.
     */
    public function testALogDeliveryThatOnlyReusesAConnectionStartsNoLookupInItsLoop(): void
    {
        if (version_compare(curl_version()['version'], '7.75.0', '<')) {
            self::markTestSkipped('needs libcurl 7.75 or later, for a CURLOPT_RESOLVE entry that expires');
        }
        if (!self::aLookupStalls()) {
            self::markTestSkipped('needs a system resolver the test can stall: mDNS on macOS, one that reads HOSTALIASES elsewhere');
        }
        $s = $this->stubAnswering(Stub::accepted());
        [$r, $took, $released, , $why] = self::runStalled(self::LINES_LOGGER . '$port = ' . $s->port . ";\n" . <<<'PHP'
            $t = new \SignalGate\Oss\HttpTransport('sgk_test-placeholder', \SignalGate\Oss\Constants::userAgent());
            $extra = new \ReflectionProperty(\SignalGate\Oss\HttpTransport::class, 'extra');
            $extra->setValue($t, [CURLOPT_RESOLVE => ['+' . $argv[1] . ':' . $port . ':127.0.0.1'], CURLOPT_DNS_CACHE_TIMEOUT => 1]);
            $c = new Client('http://' . $argv[1] . ':' . $port, 'sgk_test-placeholder', logTimeoutMs: 300, logger: $logger,
                transport: $t);
            $c->log(new Event('u_0', '198.51.100.7', 'signup'));
            $c->flush(3.0);
            $out = ['first' => $c->metrics()->snapshotFlat()];
            $extra->setValue($t, [CURLOPT_DNS_CACHE_TIMEOUT => 1]);
            usleep(1_500_000);
            sgoss_stall();
            for ($i = 1; $i <= 3; $i++) {
                $c->log(new Event('u_' . $i, '198.51.100.7', 'signup'));
            }
            $start = hrtime(true);
            $c->flush(0.5);
            $out['flush_ms'] = (hrtime(true) - $start) / 1e6;
            $out['metrics'] = $c->metrics()->snapshotFlat();
            $out['log'] = $logger->lines;
            echo json_encode($out), "\n";
            PHP, 3500);
        self::assertIsArray($r, $why);
        self::assertSame([[], []], [$r['first'], $r['metrics']], $why);
        self::assertLessThan(650, $r['flush_ms'], 'a lookup in the curl_multi loop held the flush: ' . $why);
        self::assertSame(0, $released, $why);
        $reqs = $s->requests();
        self::assertSame(['u_0', 'u_1', 'u_2', 'u_3'], array_map(static fn (StubRequest $q): string
            => json_decode($q->body, true)['user_id'], $reqs), $why);
        self::assertCount(1, array_unique(array_map(static fn (StubRequest $q): int => $q->conn, $reqs)),
            'every log on the kept connection: ' . $why);
    }

    /**
     * A delivery on a kept connection with more than LOG_CONCURRENCY logs
     * left makes one attempt that opens a connection (CURLOPT_FRESH_CONNECT)
     * and looks the name up on its own handle, so that the rest can go side
     * by side. When that lookup stalls, the attempt's timeout ends it and the
     * rest go one after another on the kept connection. As in the test
     * above, the server's name has left the DNS cache and its lookups stall:
     * close() delivers twelve logs, all of them on the kept connection, the
     * one attempt that looked the name up failed and then retried there, and
     * returns within its deadline, long before a second such attempt would
     * have timed out too. On PHP 8.1 and 8.2, which cannot set
     * CURLOPT_QUICK_EXIT, that attempt waits for the stalled lookup (the
     * documented gap), released past close()'s deadline: no attempt follows
     * it, and the eleven logs left are dropped as closed. The test skips
     * where the test above does.
     */
    public function testAFreshConnectionWhoseLookupStallsLeavesTheDeliveryOnTheKeptOne(): void
    {
        if (version_compare(curl_version()['version'], '7.75.0', '<')) {
            self::markTestSkipped('needs libcurl 7.75 or later, for a CURLOPT_RESOLVE entry that expires');
        }
        if (!self::aLookupStalls()) {
            self::markTestSkipped('needs a system resolver the test can stall: mDNS on macOS, one that reads HOSTALIASES elsewhere');
        }
        $s = $this->stubAnswering(Stub::accepted());
        [$r, $took, $released, $firstRelease, $why] = self::runStalled(self::LINES_LOGGER . '$port = ' . $s->port . ";\n" . <<<'PHP'
            $t = new \SignalGate\Oss\HttpTransport('sgk_test-placeholder', \SignalGate\Oss\Constants::userAgent());
            $extra = new \ReflectionProperty(\SignalGate\Oss\HttpTransport::class, 'extra');
            $extra->setValue($t, [CURLOPT_RESOLVE => ['+' . $argv[1] . ':' . $port . ':127.0.0.1'], CURLOPT_DNS_CACHE_TIMEOUT => 1]);
            $c = new Client('http://' . $argv[1] . ':' . $port, 'sgk_test-placeholder', logTimeoutMs: 300, logRetryBaseMs: 0,
                logger: $logger, transport: $t);
            $c->log(new Event('u_0', '198.51.100.7', 'signup'));
            $c->flush(3.0);
            $out = ['first' => $c->metrics()->snapshotFlat()];
            $extra->setValue($t, [CURLOPT_DNS_CACHE_TIMEOUT => 1]);
            usleep(1_500_000);
            sgoss_stall();
            for ($i = 1; $i <= 12; $i++) {
                $c->log(new Event('u_' . $i, '198.51.100.7', 'signup'));
            }
            $out['close_start'] = hrtime(true);
            $c->close(1.0);
            $out['close_ms'] = (hrtime(true) - $out['close_start']) / 1e6;
            $out['metrics'] = $c->metrics()->snapshotFlat();
            $out['log'] = $logger->lines;
            echo json_encode($out), "\n";
            PHP, 4500);
        self::assertIsArray($r, $why);
        self::assertSame([], $r['first'], $why);
        // Each failed attempt with a retry left writes this DEBUG line.
        self::assertCount(1, preg_grep('/^debug signalgate-oss: log attempt failed; retrying /', $r['log']),
            'one attempt opened a connection of its own, and its lookup stalled: ' . $why);
        $reqs = $s->requests();
        $users = array_map(static fn (StubRequest $q): string => json_decode($q->body, true)['user_id'], $reqs);
        sort($users, SORT_NATURAL);
        self::assertCount(1, array_unique(array_map(static fn (StubRequest $q): int => $q->conn, $reqs)),
            'every log on the kept connection: ' . $why);
        if (!defined('CURLOPT_QUICK_EXIT')) {
            if ($firstRelease !== null) {
                self::assertGreaterThan(1000.0, ($firstRelease - $r['close_start']) / 1e6, 'released before the deadline: ' . $why);
            }
            self::assertSame([['u_0', 'u_1'], ['log_dropped_total{reason="closed"}' => 11]], [$users, $r['metrics']],
                'an attempt after the deadline: ' . $why);
            return;
        }
        self::assertSame([], $r['metrics'], $why);
        self::assertSame(array_map(static fn (int $i): string => 'u_' . $i, range(0, 12)), $users, $why);
        self::assertLessThan(650, $r['close_ms'], $why);
        self::assertLessThan(4500, $took, 'the script ends at once: ' . $why);
        self::assertSame(0, $released, $why);
    }

    /**
     * Child code that defines sgoss_stall(), which turns the stall on (on
     * Linux, HOSTALIASES naming the test's FIFO) and notes when the script
     * began and when the stall went on, for the failure's message.
     */
    private const STALL_SWITCH = <<<'PHP'
        function sgoss_stall(): void
        {
            $fifo = getenv('SGOSS_STALL_ALIASES');
            if (is_string($fifo) && $fifo !== '') {
                putenv('HOSTALIASES=' . $fifo);
            }
            file_put_contents(__DIR__ . '/times.txt', $GLOBALS['sgossBegun'] . ' ' . hrtime(true));
        }

        PHP;

    /** Child code that defines $logger, a logger that keeps the client's lines ("level message") in $logger->lines. */
    private const LINES_LOGGER = <<<'PHP'
        $logger = new class implements \SignalGate\Oss\Logger {
            /** @var list<string> */
            public array $lines = [];

            public function log(string $level, string $message, array $context = []): void
            {
                $this->lines[] = $level . ' ' . $message;
            }
        };

        PHP;

    /**
     * Runs $code, PHP that sees the client's autoloader and the stalling
     * host in $argv[1] and prints one JSON line, in a child process whose
     * name lookups stall once $code has called sgoss_stall(): on macOS a
     * .local name, which mDNS gives up on after about 5 s; on Linux a name
     * without a dot and HOSTALIASES naming a FIFO nobody writes, which
     * glibc's resolver opens and waits on, until the test releases it, every
     * 20 ms once $releaseAfterMs have passed. The child sets HOSTALIASES
     * itself, after building its client: given from the start, it held the
     * whole child on some CI machines, where something before the client's
     * first attempt (PHP's start-up or the client's constructor; which is not
     * known) looked a name without a dot up, so every attempt came after the
     * release and failed in about 30 ms (runs 46381708180, 46423924065,
     * 46640897236 and 46658630514). Returns the decoded line (null when there
     * is none), how long the child ran in ms, how many times it was released,
     * the hrtime of the first release (null when none was made) and the text
     * for a failure's message, which says when the script began and when it
     * turned the stall on.
     *
     * @return array{0: mixed, 1: float, 2: int, 3: ?int, 4: string}
     */
    private static function runStalled(string $code, int $releaseAfterMs): array
    {
        [$proc, $dir, $fifo, $start] = self::startStalled($code);
        $released = 0;
        $firstRelease = null;
        try {
            while (proc_get_status($proc)['running']) {
                $ms = (hrtime(true) - $start) / 1e6;
                if ($ms > 60_000) {
                    proc_terminate($proc, 9);
                    self::fail('the child never ended');
                }
                if ($fifo !== null && $ms > $releaseAfterMs) {
                    // Past every bound: let the lookups the child still waits for go on.
                    $w = fopen($fifo, 'r+');
                    if ($w !== false) {
                        fclose($w);
                        $firstRelease ??= hrtime(true);
                        $released++;
                    }
                }
                usleep(20_000);
            }
            $took = (hrtime(true) - $start) / 1e6;
            proc_close($proc);
            $out = (string) file_get_contents($dir . '/out.txt');
            $times = is_file($dir . '/times.txt') ? explode(' ', (string) file_get_contents($dir . '/times.txt')) : [];
            $began = count($times) === 2 ? 'script began ' . round(((int) $times[0] - $start) / 1e6) . ' ms in, stall on at '
                . round(((int) $times[1] - $start) / 1e6) . ' ms; ' : 'the stall never turned on; ';
            $why = $out . file_get_contents($dir . '/err.txt') . ' (child ' . round($took) . ' ms, released ' . $released . ' times; '
                . $began . self::resolverSetup() . ')';
        } finally {
            self::removeStallDir($dir);
        }
        return [json_decode($out, true), $took, $released, $firstRelease, $why];
    }

    /**
     * Starts $code as runStalled() runs it, in a directory of its own that
     * holds the script, its out.txt and err.txt, and except on macOS the
     * FIFO. Returns the child, the directory, the FIFO (null on macOS) and the
     * hrtime the child started at.
     *
     * @return array{0: resource, 1: string, 2: ?string, 3: int}
     */
    private static function startStalled(string $code): array
    {
        $dir = sys_get_temp_dir() . '/sgoss-php-stall-' . bin2hex(random_bytes(4));
        mkdir($dir);
        $env = array_filter(getenv(), static fn (string $k): bool => stripos($k, 'proxy') === false, ARRAY_FILTER_USE_KEY);
        $fifo = null;
        if (PHP_OS_FAMILY === 'Darwin') {
            $host = 'sgoss-stall-' . bin2hex(random_bytes(4)) . '.local';
        } else {
            $host = 'sgossstall' . bin2hex(random_bytes(4));
            $fifo = $dir . '/aliases';
            self::assertTrue(function_exists('posix_mkfifo') && posix_mkfifo($fifo, 0600), 'needs ext-posix for the FIFO');
            $env['SGOSS_STALL_ALIASES'] = $fifo;
        }
        unset($env['HOSTALIASES']);
        $script = $dir . '/child.php';
        file_put_contents($script, '<?php declare(strict_types=1); $sgossBegun = hrtime(true); require '
            . var_export(dirname(__DIR__) . '/vendor/autoload.php', true)
            . ";\nuse SignalGate\\Oss\\{Client, Event, DiscardLogger};\n" . self::STALL_SWITCH . $code . "\n");
        $start = hrtime(true);
        $proc = proc_open([PHP_BINARY, $script, $host], [1 => ['file', $dir . '/out.txt', 'w'],
            2 => ['file', $dir . '/err.txt', 'w']], $pipes, null, $env);
        self::assertIsResource($proc);
        return [$proc, $dir, $fifo, $start];
    }

    /** Removes a directory startStalled() made, with what it holds. */
    private static function removeStallDir(string $dir): void
    {
        foreach (glob($dir . '/*') ?: [] as $f) {
            unlink($f);
        }
        rmdir($dir);
    }

    /**
     * Whether a name lookup stalls on this host as the stall tests make it
     * stall, probed once per class. A child that startStalled() starts, as
     * for the tests, turns the stall on and has libcurl look its host up with
     * no timeout. The lookup stalls if it still runs 500 ms after the stall
     * went on, the longest deadline the tests give one call; the child is
     * then killed. A lookup that ends sooner did not stall: musl does not read
     * HOSTALIASES, and a hosts line can end the lookup in a module before
     * glibc's dns. Without ext-posix the test cannot make the FIFO, so
     * nothing stalls either. True when the child does not turn the stall on
     * within 10 s or ends without printing the lookup's curl error number,
     * which the test then reports itself.
     */
    private static function aLookupStalls(): bool
    {
        if (self::$lookupStalls !== null) {
            return self::$lookupStalls;
        }
        if (PHP_OS_FAMILY !== 'Darwin' && !function_exists('posix_mkfifo')) {
            return self::$lookupStalls = false;
        }
        [$proc, $dir, , $start] = self::startStalled(<<<'PHP'
            sgoss_stall();
            $h = curl_init('http://' . $argv[1] . ':8080/v1/check');
            curl_setopt_array($h, [CURLOPT_NOSIGNAL => true, CURLOPT_RETURNTRANSFER => true]);
            curl_exec($h);
            echo curl_errno($h), "\n";
            PHP);
        try {
            $until = $start + 10_000_000_000;
            $on = false;
            while (proc_get_status($proc)['running']) {
                if (!$on && is_file($dir . '/times.txt')) {
                    $on = true;
                    $until = hrtime(true) + 500_000_000;
                }
                if (hrtime(true) >= $until) {
                    proc_terminate($proc, 9);
                    return self::$lookupStalls = true;
                }
                usleep(10_000);
            }
            $outcome = trim((string) file_get_contents($dir . '/out.txt'));
            return self::$lookupStalls = preg_match('/^\d+$/', $outcome) !== 1;
        } finally {
            if (proc_get_status($proc)['running']) {
                proc_terminate($proc, 9);
            }
            proc_close($proc);
            self::removeStallDir($dir);
        }
    }

    /**
     * What decides whether the stall engages, for a failure's message: the
     * libcurl version and its resolver, and on Linux the hosts line of
     * /etc/nsswitch.conf (in glibc only the dns module reads HOSTALIASES, so
     * a module before it that answers the name ends the lookup at once).
     */
    private static function resolverSetup(): string
    {
        $v = curl_version();
        $async = (($v['features'] ?? 0) & CURL_VERSION_ASYNCHDNS) !== 0 ? 'asynchronous resolver' : 'blocking resolver';
        $hosts = 'no /etc/nsswitch.conf';
        if (is_readable('/etc/nsswitch.conf')) {
            $hosts = 'no hosts line in /etc/nsswitch.conf';
            foreach (file('/etc/nsswitch.conf', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
                if (preg_match('/^\s*hosts\s*:/', $line) === 1) {
                    $hosts = 'nsswitch ' . trim($line);
                }
            }
        }
        return 'libcurl ' . $v['version'] . ', ' . $async . ', ' . $hosts;
    }

    /**
     * An attempt leaves no reference cycle: its curl handle (and so its
     * callbacks and what they read) goes with the attempt, without waiting
     * for the cycle collector, in a long-running process too.
     */
    public function testAnAttemptLeavesNoReferenceCycle(): void
    {
        $s = $this->stubAnswering(Stub::verdict('allow'));
        $t = new HttpTransport(self::KEY, 'ua/1');
        $enabled = gc_enabled();
        gc_disable();
        try {
            $x = $t->exchange($s->url . '/v1/check', '{}', new PostOptions('rid-1', 1000));
            curl_exec($x->handle);
            self::assertSame(200, $x->result(curl_errno($x->handle))->statusCode);
            $handle = \WeakReference::create($x->handle);
            unset($x);
            self::assertNull($handle->get());
        } finally {
            if ($enabled) {
                gc_enable();
            }
        }
    }

    /** The production transport, used alone: it refuses a request id that is not a token, and never throws on an answer. */
    public function testTheTransportAlone(): void
    {
        $s = $this->stubAnswering(Stub::error(503, 'X', 'y'));
        $t = new HttpTransport(self::KEY, 'ua/1');
        $resp = $t->post($s->url . '/v1/log', '{"a":1}', new PostOptions('rid-1', 1000));
        self::assertSame([503, 'rid-1', null], [$resp->statusCode, $resp->header('x-request-id'), $resp->bodyError]);
        self::assertSame('ua/1', $s->requests()[0]->header('User-Agent'));
        foreach (["rid\r\nX-Evil: 1", '', str_repeat('a', 65)] as $bad) {
            try {
                $t->post($s->url . '/v1/log', '{}', new PostOptions($bad, 1000));
                self::fail('sent');
            } catch (\SignalGate\Oss\ConfigException) {
                $this->addToAssertionCount(1);
            }
        }
        $held = $this->stubAnswering(['hold' => true]);
        $start = hrtime(true);
        try {
            $t->post($held->url . '/v1/log', '{}', new PostOptions('r', 5000, hrtime(true) + 100_000_000));
            self::fail('no exception');
        } catch (NetworkException $e) {
            self::assertStringStartsWith('cancelled calling ' . $held->url . ':', $e->getMessage());
        }
        self::assertLessThan(250, (hrtime(true) - $start) / 1e6, 'the halt ends the attempt before its own timeout');
        try {
            $t->post($held->url . '/v1/log', '{}', new PostOptions('r', 100));
            self::fail('no exception');
        } catch (CheckTimeoutException $e) {
            self::assertSame('timed out after 100 ms calling ' . $held->url, $e->getMessage());
        }
    }
}
