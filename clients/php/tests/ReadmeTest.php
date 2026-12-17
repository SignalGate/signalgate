<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use SignalGate\Oss\Tests\Support\ClientTestCase;
use SignalGate\Oss\Tests\Support\Stub;
use SignalGate\Oss\Tests\Support\StubRequest;

/** The README's complete example lints and runs. */
final class ReadmeTest extends ClientTestCase
{
    /** The README's first php block that defines signup(). */
    private static function example(): string
    {
        $readme = (string) file_get_contents(dirname(__DIR__) . '/README.md');
        preg_match_all('/^```php\n(.*?)^```$/sm', $readme, $m);
        foreach ($m[1] as $block) {
            if (str_contains($block, 'function signup(')) {
                return $block;
            }
        }
        self::fail('the README has no php block that defines signup()');
    }

    /**
     * The example lints, runs as a whole against a stub (its client built
     * from SIGNALGATE_OSS_URL and SIGNALGATE_OSS_API_KEY, then closed), and
     * its gate does what it says: a block makes no log, an allow logs the
     * completed step with the second envelope.
     */
    public function testTheCompleteExampleLintsAndRuns(): void
    {
        $dir = sys_get_temp_dir() . '/sgoss-php-readme-' . bin2hex(random_bytes(4));
        mkdir($dir);
        $example = $dir . '/example.php';
        file_put_contents($example, self::example());
        $driver = $dir . '/driver.php';
        file_put_contents($driver, '<?php declare(strict_types=1); require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true)
            . '; require ' . var_export($example, true) . ';'
            . ' $block = new SignalGate\Oss\Client($argv[1], "sgk_test-placeholder");'
            . ' $allow = new SignalGate\Oss\Client($argv[2], "sgk_test-placeholder");'
            . ' echo json_encode([signup($block, "ann@example.com", "198.51.100.7", "sgo1.first", "sgo1.second"),'
            . ' signup($allow, "bob@example.com", "203.0.113.9", "sgo1.first", "sgo1.second")]);'
            . ' $block->close(); $allow->close();');
        $blocking = $this->stubAnswering(Stub::verdict('block'));
        $allowing = $this->stub(['by_path' => ['/v1/check' => [Stub::verdict('allow')], '/v1/log' => [Stub::accepted()]]]);
        $whole = $this->stubAnswering(Stub::verdict('allow'));
        $env = ['SIGNALGATE_OSS_URL' => $whole->url, 'SIGNALGATE_OSS_API_KEY' => 'sgk_test-placeholder'];
        try {
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($example) . ' 2>&1', $lint, $code);
            self::assertSame(0, $code, implode("\n", $lint));
            [$code, $out] = self::runCommand([PHP_BINARY, '-d', 'auto_prepend_file=' . dirname(__DIR__) . '/vendor/autoload.php',
                $example], $env);
            self::assertSame(0, $code, $out);
            [$code, $out] = self::runCommand([PHP_BINARY, $driver, $blocking->url, $allowing->url], $env);
        } finally {
            foreach ([$example, $driver] as $f) {
                unlink($f);
            }
            rmdir($dir);
        }
        self::assertSame(0, $code, $out);
        $lines = preg_split('/\R/', rtrim($out));
        self::assertSame('[false,true]', end($lines), $out);
        self::assertSame(['/v1/check'], array_map(static fn (StubRequest $r): string => $r->path, $blocking->requests()));
        $reqs = $allowing->requests();
        self::assertSame(['/v1/check', '/v1/log'], array_map(static fn (StubRequest $r): string => $r->path, $reqs));
        $check = json_decode($reqs[0]->body, true);
        $log = json_decode($reqs[1]->body, true);
        self::assertSame(['bob@example.com', '203.0.113.9', 'signup', 'sgo1.first', ['plan' => 'free']],
            [$check['user_id'], $check['ip'], $check['method'], $check['envelope'], $check['custom']]);
        self::assertSame(['bob@example.com', 'signup', 'sgo1.second'], [$log['user_id'], $log['method'], $log['envelope']]);
        self::assertSame(0, $whole->count(), 'the example as a whole builds its client and closes it');
    }
}
