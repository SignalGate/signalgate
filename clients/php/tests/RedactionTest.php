<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use SignalGate\Oss\Client;
use SignalGate\Oss\ConfigException;
use SignalGate\Oss\Constants;
use SignalGate\Oss\Event;
use SignalGate\Oss\HttpTransport;
use SignalGate\Oss\NetworkException;
use SignalGate\Oss\ServerException;
use SignalGate\Oss\Tests\Support\CaptureLogger;
use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Stub;

/** The API key, the event's values and the URL beyond its origin never show. */
final class RedactionTest extends ClientTestCase
{
    /** A key-shaped value only this test uses, so any appearance of it is a leak. */
    private const SENTINEL = 'sgk_redaction-sentinel-7f3a';

    /** No dump of a client or of its transport shows the key: var_dump, print_r, var_export, an array cast, json, a string. */
    public function testNoObjectShowsTheKey(): void
    {
        $c = new Client('http://127.0.0.1:1', self::SENTINEL, logger: new CaptureLogger());
        $t = new HttpTransport(self::SENTINEL, 'ua');
        foreach ([$c, $t] as $o) {
            ob_start();
            var_dump($o);
            $dumps = [ob_get_clean(), print_r($o, true), var_export($o, true), print_r((array) $o, true),
                (string) json_encode($o), (string) $o, print_r(get_object_vars($o), true)];
            foreach ($dumps as $i => $d) {
                self::assertStringNotContainsString(self::SENTINEL, $d, get_class($o) . ' dump ' . $i);
                self::assertStringNotContainsString('redaction-sentinel', $d, get_class($o) . ' dump ' . $i);
            }
            try {
                serialize($o);
                self::fail('serialised');
            } catch (\LogicException $e) {
                self::assertStringNotContainsString(self::SENTINEL, $e->getMessage());
            }
            try {
                $copy = clone $o;
                self::fail('cloned ' . get_class($copy));
            } catch (\Error $e) {
                self::assertStringContainsString('__clone', $e->getMessage());
            }
        }
        try {
            unserialize('O:21:"SignalGate\Oss\Client":0:{}');
            self::fail('unserialised');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
        $c->close();
    }

    /**
     * Through every path a run can take (verdicts, refusals, outages,
     * retries, drops, failed open and thrown), no log line, no context value
     * and no exception message holds the key, an event value or the URL's
     * path.
     */
    public function testTheKeyIsInNoLineAndNoMessage(): void
    {
        $event = new Event('user-sentinel-91', '203.0.113.91', 'method-sentinel', '2026-01-02T03:04:05.678Z',
            'sgo1.envelope-sentinel', ['custom-sentinel' => 'value-sentinel']);
        $secrets = [self::SENTINEL, 'redaction-sentinel', 'user-sentinel', '203.0.113.91', 'method-sentinel', 'envelope-sentinel',
            'custom-sentinel', 'value-sentinel', 'path-sentinel'];
        $answers = [Stub::verdict('block', 'ENVELOPE_MISSING'), Stub::verdict('future-action'), Stub::error(401, 'UNAUTHORIZED', 'k'),
            Stub::error(400, 'VALIDATION_FAILED', 'v'), Stub::error(503, 'INTERNAL_ERROR', 'x'), Stub::answer(307, ['Location' =>
            'http://elsewhere.example/'], ''), Stub::answer(200, [], 'not json'), ['hold' => true]];
        $texts = [];
        foreach ($answers as $answer) {
            $s = $this->stubAnswering($answer);
            foreach ([true, false] as $failOpen) {
                $logs = new CaptureLogger();
                $c = new Client($s->url . '/path-sentinel', self::SENTINEL, checkTimeoutMs: 200, logTimeoutMs: 200, logRetryBaseMs: 1,
                    logMaxRetries: 1, failOpen: $failOpen, logger: $logs);
                try {
                    $c->check($event);
                } catch (\Throwable $e) {
                    $texts[] = $e->getMessage();
                    $texts[] = (string) $e;
                }
                $c->log($event);
                $c->log(new Event('user-sentinel-2', 'ip', 'm', custom: ['custom-sentinel' => NAN]));
                $c->close(1.0);
                $c->log($event);
                foreach ($logs->lines as [$level, $message, $context]) {
                    $texts[] = $message;
                    $texts[] = (string) json_encode($context);
                }
            }
        }
        $c = new Client(Stub::closedPortUrl() . '/path-sentinel', self::SENTINEL, failOpen: false, logger: new CaptureLogger());
        try {
            $c->check($event);
        } catch (\Throwable $e) {
            $texts[] = $e->getMessage();
        }
        self::assertGreaterThan(40, count($texts));
        foreach ($texts as $text) {
            foreach ($secrets as $secret) {
                self::assertStringNotContainsString($secret, $text);
            }
        }
    }

    /**
     * Neither the key nor the base URL (which may hold a password) is in a
     * trace: #[\SensitiveParameter] redacts them from the arguments a trace
     * records (PHP 8.2 and later), the URLs made from the base URL too, and
     * PHP 8.1, which ignores the attribute, records none with
     * zend.exception_ignore_args on (the production setting); this suite
     * runs with it off.
     */
    public function testTheKeyAndTheUrlAreInNoTrace(): void
    {
        self::assertSame('0', ini_get('zend.exception_ignore_args'));
        $script = '<?php require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ';'
            . 'foreach ([fn () => new SignalGate\Oss\Client("ftp://x", ' . var_export(self::SENTINEL, true) . '),'
            . ' fn () => new SignalGate\Oss\Client("http://x", ' . var_export(self::SENTINEL, true) . ', checkTimeoutMs: 0),'
            . ' fn () => new SignalGate\Oss\HttpTransport(' . var_export(self::SENTINEL . ' ', true) . ', "ua"),'
            . ' fn () => new SignalGate\Oss\Client("http://u:pw-sentinel-91@sg.example:8080", "sgk_test-placeholder"),'
            . ' fn () => new SignalGate\Oss\Client("http://u:pw-sentinel-92:8080", "sgk_test-placeholder"),'
            . ' fn () => (new SignalGate\Oss\Client(' . var_export(Stub::closedPortUrl() . '/path-sentinel-93', true)
            . ', "sgk_test-placeholder", failOpen: false, logger: new SignalGate\Oss\DiscardLogger()))'
            . '->check(new SignalGate\Oss\Event("u", "198.51.100.7", "m"))] as $f) {'
            . ' try { $f(); } catch (Throwable $e) { echo get_class($e), "\n", $e->getTraceAsString(), "\n",'
            . ' print_r($e->getTrace(), true), "\n", $e, "\n"; } }';
        $file = sys_get_temp_dir() . '/sgoss-php-trace-' . bin2hex(random_bytes(4)) . '.php';
        file_put_contents($file, $script);
        $ignore = PHP_VERSION_ID >= 80200 ? '0' : '1';
        try {
            exec(escapeshellarg(PHP_BINARY) . ' -d zend.exception_ignore_args=' . $ignore . ' ' . escapeshellarg($file) . ' 2>&1',
                $out, $code);
        } finally {
            unlink($file);
        }
        $text = implode("\n", $out);
        self::assertSame(0, $code, $text);
        self::assertSame(5, substr_count($text, ConfigException::class . "\n"), $text);
        self::assertSame(1, substr_count($text, NetworkException::class . "\n"), $text);
        self::assertStringNotContainsString('redaction-sentinel', $text);
        self::assertStringNotContainsString('sgk_redacti', $text, 'not even the 15 characters a trace string keeps');
        self::assertStringNotContainsString('pw-sen', $text, 'not even the head of the password a trace string keeps');
        self::assertStringNotContainsString('path-sentinel', $text);
        if (PHP_VERSION_ID >= 80200) {
            self::assertStringContainsString('SensitiveParameterValue', $text);
        }
    }

    /**
     * No function that can throw is given the key once the client is built,
     * so a check's exception has the key in no frame of its trace (nor of
     * its previous exception's), on every PHP version, PHP 8.1 included,
     * with the arguments recorded: when curl refuses an option (the
     * attempt's constructor throws), when curl_setopt_array itself throws
     * (its own frame's arguments, which no attribute can hide), and when no
     * answer comes. On PHP 8.2 and later the URL is in none either.
     */
    public function testNoFrameOfARequestHoldsTheKey(): void
    {
        $key = var_export(self::SENTINEL, true);
        $script = '<?php require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ';'
            . ' $check = function (array $extra, #[\\SensitiveParameter] string $url) { $t = new SignalGate\Oss\HttpTransport(' . $key . ', "ua");'
            . ' (new ReflectionProperty(SignalGate\Oss\HttpTransport::class, "extra"))->setValue($t, $extra);'
            . ' (new SignalGate\Oss\Client($url, ' . $key . ', checkTimeoutMs: 500, failOpen: false, transport: $t,'
            . ' logger: new SignalGate\Oss\DiscardLogger()))->check(new SignalGate\Oss\Event("u", "198.51.100.7", "m")); };'
            . ' foreach ([[[CURLOPT_SSLVERSION => 1000], "http://127.0.0.1:1/path-sentinel-94"],'
            . ' [["not-an-option" => 1], "http://127.0.0.1:1/path-sentinel-95"],'
            . ' [[], ' . var_export(Stub::closedPortUrl() . '/path-sentinel-96', true) . ']] as [$extra, $url]) {'
            . ' try { $check($extra, $url); echo "no exception\n"; } catch (Throwable $e) {'
            . ' echo get_class($e), ": ", $e->getMessage(), "\n";'
            . ' for ($x = $e; $x !== null; $x = $x->getPrevious()) { echo get_class($x), "\n", $x->getTraceAsString(), "\n",'
            . ' print_r($x->getTrace(), true), "\n"; } echo $e, "\n"; } }';
        $file = sys_get_temp_dir() . '/sgoss-php-trace-' . bin2hex(random_bytes(4)) . '.php';
        file_put_contents($file, $script);
        try {
            exec(escapeshellarg(PHP_BINARY) . ' -d zend.exception_ignore_args=0 ' . escapeshellarg($file) . ' 2>&1', $out, $code);
        } finally {
            unlink($file);
        }
        $text = implode("\n", $out);
        self::assertSame(0, $code, $text);
        self::assertStringContainsString('NetworkException: network error calling http://127.0.0.1:1: the request could not be set up',
            $text);
        self::assertStringContainsString('NetworkException: network error calling http://127.0.0.1:1: the transport threw an '
            . 'unexpected ValueError', $text);
        self::assertStringContainsString("\nValueError\n#0 ", $text, 'the trace of curl_setopt_array\'s own exception');
        self::assertStringContainsString('Exchange.php(', $text);
        self::assertStringContainsString('): curl_setopt_array(Object(CurlHandle), Array)', $text, 'with its frame');
        self::assertMatchesRegularExpression('/\[function\] => curl_setopt_array\s+\[args\] => Array\s+\(\s+\[0\] => CurlHandle/',
            $text, 'and the frame\'s arguments recorded');
        self::assertMatchesRegularExpression('/\\[' . CURLOPT_POSTFIELDS . '\\] => \\{"user_id":"u"/', $text,
            'the options curl_setopt_array was given');
        self::assertSame(3, substr_count($text, "\nSignalGate\\Oss\\NetworkException\n#0 "), $text);
        self::assertStringNotContainsString('no exception', $text);
        foreach (['redaction-sentinel', 'sgk_redacti', 'Bearer', 'Authorization'] as $leak) {
            self::assertStringNotContainsString($leak, $text);
        }
        if (PHP_VERSION_ID >= 80200) {
            self::assertStringNotContainsString('path-sentinel', $text);
            self::assertStringContainsString('SensitiveParameterValue', $text);
        }
    }

    /** A refusal never repeats the request: the server's error text, never the event. */
    public function testAServerErrorNeverRepeatsTheRequest(): void
    {
        $s = $this->stubAnswering(Stub::error(400, 'VALIDATION_FAILED', 'ip is not an address'));
        [$c] = $this->client($s->url);
        try {
            $c->check(new Event('user-sentinel', '203.0.113.91', 'm', envelope: 'sgo1.envelope-sentinel'));
            self::fail('no exception');
        } catch (ServerException $e) {
            self::assertSame('[400] VALIDATION_FAILED: ip is not an address', $e->getMessage());
        }
    }

    /** The source never turns on curl's verbose output, which would print the request's headers. */
    public function testNoSourceTurnsOnCurlsVerboseOutput(): void
    {
        foreach (glob(dirname(__DIR__) . '/src/{,Internal/}*.php', GLOB_BRACE) ?: [] as $f) {
            $src = (string) file_get_contents($f);
            foreach (['CURLOPT_' . 'VERBOSE', 'CURLOPT_' . 'STDERR', 'CURLINFO_' . 'HEADER_OUT', 'var_' . 'dump(', 'print_' . 'r('] as $bad) {
                self::assertStringNotContainsString($bad, $src, basename($f));
            }
        }
        self::assertSame(Constants::LOG_PREFIX, 'signalgate-oss: ');
    }
}
