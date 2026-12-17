<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use SignalGate\Oss\Client;
use SignalGate\Oss\ConfigException;
use SignalGate\Oss\Constants;
use SignalGate\Oss\DiscardLogger;
use SignalGate\Oss\Tests\Support\CaptureLogger;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Contract;
use SignalGate\Oss\Tests\Support\FakeTransport;

/** The constructor: the base URL rule, the API key and the options. */
final class ConfigTest extends ClientTestCase
{
    /** Text no refusal may print: parts of the URLs below that only the URL holds. */
    private const NEVER_PRINTED = ['alice', 's3cret', 'admin', 'pw', '2024', 'secret', 'tok3n', 'localhost',
        '127.0.0.1', '99999', '65536', 'a:b', 'ftp', 'files.example', 'sg.example', 'ex%61mple'];

    /** @return iterable<string, array{0: mixed, 1: string}> */
    public static function refusedBaseUrls(): iterable
    {
        $at = 'baseUrl holds an "@"';
        $scheme = 'baseUrl must be an absolute http or https URL';
        $colon = 'baseUrl has a ":" in its host name';
        $control = 'baseUrl holds a space, a control character or a backslash';
        $cases = [
            ['http://admin:2024/secret@localhost:8080', $at],
            ['http://alice/x@localhost:8080', $at],
            ['http://alice:12?x@localhost:8080', $at],
            ['http://alice:12#x@localhost:8080', $at],
            ['http://alice:12/x?y#z@localhost:8080', $at],
            ['admin:secret@localhost:8080', $at],
            ['alice:s3cretpw@localhost:8080', $at],
            ['tok3nvalue:x@sg.example.com', $at],
            ['https://proxy.example/@team/sg', $at],
            ['localhost:8080', $scheme],
            ['tok3nvalue:x', $scheme],
            ['ftp://files.example.com', $scheme],
            ['http:files.example.com', $scheme],
            ['//localhost:8080', $scheme],
            ['http://a:b:8080', $colon],
            ['http://alice:s3cret:8080', $colon],
            ['http://admin:pw:127.0.0.1:1', $colon],
            ['http://alice:s3cretpw.localhost:8080', $colon],
            ['https://alice:s3cret:443/sg', $colon],
            ["http://alice:pw\u{FF20}localhost:8080", 'baseUrl holds a character outside ASCII'],
            ['http://localhost:99999', 'baseUrl has a port above 65535'],
            ['http://localhost:65536', 'baseUrl has a port above 65535'],
            ['http://[::1', 'baseUrl is not a valid URL'],
            ['http://[::1]x:8080', 'baseUrl has an invalid port'],
            ['http://[::1]:80x', 'baseUrl has an invalid port'],
            ['http://localhost:8x', 'baseUrl is not a valid URL'],
            ['http://ex%61mple.com', 'baseUrl has a host name that is not a DNS name'],
            ['http://localhost/?', 'baseUrl must not carry a query or fragment'],
            ['http://localhost#', 'baseUrl must not carry a query or fragment'],
            ['http://localhost/x?y=1', 'baseUrl must not carry a query or fragment'],
            ['http://', 'baseUrl must include a host'],
            ['https:///x', 'baseUrl must include a host'],
            ['http://:8080', 'baseUrl must include a host'],
            ['http://local host', $control],
            ["http://local\nhost", $control],
            ["http://local\thost:8080", $control],
            ["http://localhost\x7f", $control],
            ['http://localhost\\@x', $at],
            ['http://localhost\\x', $control],
            ['', 'baseUrl must be a non-empty string'],
            ['   ', 'baseUrl must be a non-empty string'],
            [null, 'baseUrl must be a non-empty string'],
            [8080, 'baseUrl must be a non-empty string'],
        ];
        foreach ($cases as [$url, $want]) {
            yield Contract::label($url) => [$url, $want];
        }
    }

    /**
     * Each refusal is a ConfigException that names its fault and prints no
     * part of the URL (no user name, password, host, port or scheme), and no
     * line is logged.
     */
    #[DataProvider('refusedBaseUrls')]
    public function testAnInvalidBaseUrlIsRefused(mixed $url, string $want): void
    {
        $logs = new CaptureLogger();
        try {
            new Client($url, self::KEY, logger: $logs);
            self::fail('accepted');
        } catch (ConfigException $e) {
            self::assertStringStartsWith($want, $e->getMessage());
            foreach (self::NEVER_PRINTED as $part) {
                self::assertStringNotContainsString($part, $e->getMessage(), 'the refusal printed ' . $part);
            }
            self::assertNull($e->getPrevious());
        }
        self::assertSame([], $logs->lines);
    }

    /** @return iterable<string, array{0: string, 1: string, 2: string}> */
    public static function acceptedBaseUrls(): iterable
    {
        $cases = [
            ['http://[::1]:8080', 'http://[::1]:8080', 'http://[::1]:8080/v1/check'],
            ['http://[2001:DB8::7]', 'http://[2001:db8::7]:80', 'http://[2001:DB8::7]/v1/check'],
            ['http://[::ffff:192.0.2.4]:9', 'http://[::ffff:192.0.2.4]:9', 'http://[::ffff:192.0.2.4]:9/v1/check'],
            ['http://localhost', 'http://localhost:80', 'http://localhost/v1/check'],
            ['http://localhost:0', 'http://localhost:0', 'http://localhost:0/v1/check'],
            ['http://localhost:065535/', 'http://localhost:65535', 'http://localhost:065535/v1/check'],
            ['https://127.0.0.1:8443', 'https://127.0.0.1:8443', 'https://127.0.0.1:8443/v1/check'],
            ['  https://Edge.Example.com/sg//  ', 'https://edge.example.com:443', 'https://Edge.Example.com/sg/v1/check'],
            ['HTTP://my_host.example:8080/a/b/', 'http://my_host.example:8080', 'HTTP://my_host.example:8080/a/b/v1/check'],
            ['http://proxy.example/%40team/sg', 'http://proxy.example:80', 'http://proxy.example/%40team/sg/v1/check'],
        ];
        foreach ($cases as $c) {
            yield $c[0] => $c;
        }
    }

    /**
     * A valid base URL: the origin (the default port filled in, the host
     * lower-cased, IPv6 kept in brackets) is the INFO line's server, and the
     * client calls the base URL plus /v1/check and /v1/log (a path prefix
     * kept, trailing slashes stripped).
     */
    #[DataProvider('acceptedBaseUrls')]
    public function testTheBaseUrlRoutesCheckAndLog(string $url, string $origin, string $check): void
    {
        $t = FakeTransport::verdict('allow');
        $logs = new CaptureLogger();
        $c = new Client($url, self::KEY, transport: $t, logger: $logs);
        $c->check(self::sampleEvent());
        $c->log(self::sampleEvent());
        $c->close();
        self::assertSame($origin, $logs->lines[0][2]['server']);
        self::assertSame($check, $t->calls[0]['url']);
        self::assertSame(substr($check, 0, -strlen('check')) . 'log', $t->calls[1]['url']);
    }

    /** The constructor logs the server and the version once at INFO, makes no request and counts nothing. */
    public function testTheConstructorLogsTheServerOnceAtInfo(): void
    {
        $t = FakeTransport::verdict('allow');
        $logs = new CaptureLogger();
        $c = new Client('http://127.0.0.1:1/prefix', self::KEY, transport: $t, logger: $logs);
        self::assertSame([['info', 'signalgate-oss: client ready server=http://127.0.0.1:1 version=' . Constants::SDK_VERSION,
            ['server' => 'http://127.0.0.1:1', 'version' => Constants::SDK_VERSION]]], $logs->lines);
        self::assertSame([], $t->calls);
        self::assertSame([], $c->metrics()->snapshotFlat());
    }

    /** @return iterable<string, array{0: mixed}> */
    public static function badKeys(): iterable
    {
        foreach (['', ' ', 'sgk_a b', "sgk_a\n", "sgk_\u{00e9}", "sgk_\x7f", "\tsgk_x", null, 42, ['sgk_x']] as $k) {
            yield Contract::label($k) => [$k];
        }
    }

    /** The API key must be non-empty visible ASCII; the refusal never repeats it. */
    #[DataProvider('badKeys')]
    public function testTheApiKeyMustBeVisibleAscii(mixed $key): void
    {
        try {
            new Client('http://127.0.0.1:1', $key, logger: new DiscardLogger());
            self::fail('accepted');
        } catch (ConfigException $e) {
            self::assertStringStartsWith('apiKey must be', $e->getMessage());
            if (is_string($key) && trim($key) !== '') {
                self::assertStringNotContainsString(trim($key), $e->getMessage());
            }
        }
    }

    /** No format check is made on a visible ASCII key: one of another product is sent as it is. */
    public function testAKeyOfAnotherFormIsSentAsItIs(): void
    {
        $s = $this->stubAnswering(\SignalGate\Oss\Tests\Support\Stub::verdict('allow'));
        [$c] = $this->client($s->url, apiKey: 'key_of_another_product_0123456789');
        $c->check(self::sampleEvent());
        self::assertSame('Bearer key_of_another_product_0123456789', $s->requests()[0]->header('Authorization'));
    }

    /** @return iterable<string, array{0: string, 1: mixed, 2: string}> */
    public static function badOptions(): iterable
    {
        $cases = [];
        foreach (['checkTimeoutMs', 'logTimeoutMs'] as $o) {
            $cases[] = [$o, 0, 'must be at least 1'];
            $cases[] = [$o, -1, 'must be at least 1'];
            $cases[] = [$o, 2147483648, 'must be at most 2147483647'];
        }
        $cases[] = ['logQueueCapacity', 0, 'must be at least 1'];
        $cases[] = ['logMaxRetries', -1, 'must be at least 0'];
        $cases[] = ['logRetryBaseMs', -1, 'must be at least 0'];
        $cases[] = ['logRetryBaseMs', 2147483648, 'must be at most 2147483647'];
        foreach (['checkTimeoutMs', 'logTimeoutMs', 'logQueueCapacity', 'logMaxRetries', 'logRetryBaseMs'] as $o) {
            $cases[] = [$o, 1.5, 'must be an int, got float'];
            $cases[] = [$o, 3000.0, 'must be an int, got float'];
            $cases[] = [$o, true, 'must be an int, got bool'];
            $cases[] = [$o, '3000', 'must be an int, got string'];
            $cases[] = [$o, null, 'must be an int, got null'];
        }
        $cases[] = ['failOpen', 1, 'must be a bool, got int'];
        $cases[] = ['failOpen', 'yes', 'must be a bool, got string'];
        $cases[] = ['failOpen', null, 'must be a bool, got null'];
        $cases[] = ['transport', new \stdClass(), 'must be a SignalGate\Oss\Transport, got stdClass'];
        $cases[] = ['transport', 'curl', 'must be a SignalGate\Oss\Transport, got string'];
        $cases[] = ['logger', new \stdClass(), 'must be a SignalGate\Oss\Logger or a Psr\Log\LoggerInterface, got stdClass'];
        $cases[] = ['logger', static function (): void {
        }, 'must be a SignalGate\Oss\Logger or a Psr\Log\LoggerInterface, got Closure'];
        foreach ($cases as [$o, $v, $want]) {
            yield $o . ' ' . Contract::label($v) => [$o, $v, $want];
        }
    }

    /** Each option has its type and its bounds: a ConfigException names the option and the fault. */
    #[DataProvider('badOptions')]
    public function testEveryOptionIsChecked(string $option, mixed $value, string $want): void
    {
        $this->expectException(ConfigException::class);
        $this->expectExceptionMessage($option . ' ' . $want);
        new Client('http://127.0.0.1:1', self::KEY, ...[$option => $value]);
    }

    /** The smallest values are accepted: 1 ms timeouts, a queue of 1, no retry and no backoff. */
    public function testTheNumericOptionsHaveTheirMinimums(): void
    {
        $c = new Client('http://127.0.0.1:1', self::KEY, checkTimeoutMs: 1, logTimeoutMs: 1, logQueueCapacity: 1,
            logMaxRetries: 0, logRetryBaseMs: 0, failOpen: false, logger: new DiscardLogger());
        $c->close();
        $c = new Client('http://127.0.0.1:1', self::KEY, checkTimeoutMs: 2147483647, logTimeoutMs: 2147483647,
            logRetryBaseMs: 2147483647, logger: new DiscardLogger());
        $c->close(0.01);
        $this->addToAssertionCount(1);
    }

    /** A misspelt option is an engine error naming it, never silently ignored. */
    public function testAMisspeltOptionIsAnError(): void
    {
        try {
            new Client('http://127.0.0.1:1', self::KEY, ...['check_timeout_ms' => 5]);
            self::fail('accepted');
        } catch (\Error $e) {
            self::assertStringContainsString('check_timeout_ms', $e->getMessage());
        }
    }
}
