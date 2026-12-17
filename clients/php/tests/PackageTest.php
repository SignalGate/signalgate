<?php

declare(strict_types=1);

namespace SignalGate\Oss\Tests;

use PHPUnit\Framework\TestCase;
use SignalGate\Oss\Constants;

/** The package: its manifest, its version, its public surface, its sources and its legal files. */
final class PackageTest extends TestCase
{
    private static function dir(): string
    {
        return dirname(__DIR__);
    }

    /** @return array<string, mixed> */
    private static function composer(): array
    {
        return json_decode((string) file_get_contents(self::dir() . '/composer.json'), true, 512, JSON_THROW_ON_ERROR);
    }

    /** The version is a release version, declared once, in Constants; composer.json carries none (Composer takes the tag's). */
    public function testTheVersionIsAReleaseVersion(): void
    {
        self::assertMatchesRegularExpression('/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?\z/',
            Constants::SDK_VERSION);
        self::assertArrayNotHasKey('version', self::composer());
        $src = (string) file_get_contents(self::dir() . '/src/Constants.php');
        self::assertSame(1, preg_match_all('/^    public const SDK_VERSION = \'[^\']*\'; \/\/ set by make set-version$/m', $src));
        self::assertSame(1, substr_count($src, 'SDK_VERSION ='));
    }

    /** The manifest: the name, the licence, no publish guard and PHP with curl and json as the only requirements. */
    public function testNoPublishGuardAndNoRuntimeDependency(): void
    {
        $c = self::composer();
        self::assertSame(Constants::PACKAGE_NAME, $c['name']);
        self::assertSame('library', $c['type']);
        self::assertSame('Apache-2.0', $c['license']);
        self::assertSame(['php' => '>=8.1', 'ext-curl' => '*', 'ext-json' => '*'], $c['require']);
        self::assertSame(['phpunit/phpunit'], array_keys($c['require-dev']));
        self::assertMatchesRegularExpression('/^[0-9]+\.[0-9]+\.[0-9]+\z/', $c['require-dev']['phpunit/phpunit'], 'an exact pin');
        self::assertArrayNotHasKey('extra', $c, 'the publish guard came back');
        self::assertSame(['SignalGate\\Oss\\' => 'src/'], $c['autoload']['psr-4']);
        self::assertSame([], $c['config']['allow-plugins']);
        self::assertFalse($c['config']['notify-on-install'], 'an install of the tests\' dependencies sends Packagist no statistics');
        foreach (['homepage', 'support', 'repositories', 'scripts', 'minimum-stability'] as $k) {
            self::assertArrayNotHasKey($k, $c);
        }
    }

    /** No package of the SignalGate vendor but this one is installed, so no other package's classes answer to its names. */
    public function testOnlyThisPackageOfItsVendorIsInstalled(): void
    {
        $installed = json_decode((string) file_get_contents(self::dir() . '/vendor/composer/installed.json'), true);
        foreach ($installed['packages'] ?? $installed as $p) {
            self::assertStringStartsNotWith('signalgate/', $p['name']);
        }
    }

    /** The public classes of the package, pinned: everything else is under SignalGate\Oss\Internal. */
    public function testThePublicSurface(): void
    {
        $names = array_map(static fn (string $f): string => basename($f, '.php'), glob(self::dir() . '/src/*.php') ?: []);
        sort($names);
        self::assertSame(['CheckResult', 'CheckTimeoutException', 'Client', 'ClientException', 'ConfigException', 'Constants',
            'Detail', 'DiscardLogger', 'ErrorLogLogger', 'Event', 'HttpResponse', 'HttpTransport', 'Logger',
            'MalformedResponseException', 'Metrics', 'NetworkException', 'PostOptions', 'ServerException', 'Transport'], $names);
        foreach (glob(self::dir() . '/src/Internal/*.php') ?: [] as $f) {
            self::assertStringContainsString(' * @internal', (string) file_get_contents($f), basename($f));
        }
        $public = array_map(static fn (\ReflectionMethod $m): string => $m->getName(),
            (new \ReflectionClass(\SignalGate\Oss\Client::class))->getMethods(\ReflectionMethod::IS_PUBLIC));
        sort($public);
        self::assertSame(['__construct', '__debugInfo', '__destruct', '__serialize', '__toString', '__unserialize', 'check', 'close',
            'flush', 'log', 'metrics'], $public);
        self::assertTrue((new \ReflectionClass(\SignalGate\Oss\Client::class))->isFinal());
    }

    /** Every PHP file of the package and its tests declares strict_types and passes php -l. */
    public function testEverySourceFileIsStrictAndLints(): void
    {
        $files = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::dir(), \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            // Windows writes the path with \, which the pattern below would not match.
            $rel = str_replace('\\', '/', substr($f->getPathname(), strlen(self::dir()) + 1));
            if ($f->getExtension() === 'php' && preg_match('#^(src|tests|tests-t1)/#', $rel) === 1) {
                $files[] = $f->getPathname();
            }
        }
        sort($files);
        self::assertGreaterThan(30, count($files));
        foreach ($files as $f) {
            self::assertStringStartsWith("<?php\n\ndeclare(strict_types=1);\n", (string) file_get_contents($f), $f);
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f) . ' 2>&1', $out, $code);
            self::assertSame(0, $code, $f . ': ' . implode("\n", $out));
        }
    }

    /**
     * The package carries its LICENSE and NOTICE. That they are the
     * repository's, byte for byte, is the root module's test
     * (internal/ci TestLegalFiles_PackageCopies), so this suite reads no
     * file of the repository root for it.
     */
    public function testThePackageCarriesItsLegalFiles(): void
    {
        foreach (['LICENSE', 'NOTICE'] as $name) {
            self::assertFileExists(self::dir() . '/' . $name);
            self::assertGreaterThan(0, filesize(self::dir() . '/' . $name), $name);
        }
    }

    /**
     * The checkout gives the tests LF line ends everywhere, and an archive
     * of the package (or a path repository's copy of it) leaves its tests
     * and a developer's install of its own out.
     */
    public function testTheGitAttributes(): void
    {
        $attrs = (string) file_get_contents(self::dir() . '/.gitattributes');
        self::assertStringStartsWith("* text=auto eol=lf\n", $attrs);
        foreach (['/tests', '/tests-t1', '/phpunit.xml', '/phpunit.t1.xml', '/vendor', '/composer.lock', '/.composer'] as $p) {
            self::assertStringContainsString("\n" . $p . " export-ignore\n", $attrs);
        }
    }

    /**
     * The install the README gives works as written: its composer.json,
     * with the path repository pointed at this checkout, installs the
     * package offline (Packagist off, no network) at the default
     * minimum-stability, as a copy that leaves the tests and this
     * checkout's own vendor/ out, and its autoloader finds the client.
     */
    public function testTheDocumentedInstallWorks(): void
    {
        $composer = self::composerBinary();
        $readme = (string) file_get_contents(self::dir() . '/README.md');
        self::assertSame(1, preg_match('/^## Install\n.*?^```json\n(.*?)^```$/ms', $readme, $m), 'the README has its json block');
        foreach (['README' => $m[1]] as $doc => $json) {
            $project = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
            self::assertSame('path', $project['repositories'][0]['type'], $doc);
            self::assertSame(['signalgate/signalgate-oss'], array_keys($project['require']), $doc);
            $project['repositories'][0]['url'] = self::dir();
            $project['repositories'][] = ['packagist.org' => false];
            $dir = sys_get_temp_dir() . '/sgoss-php-install-' . bin2hex(random_bytes(4));
            mkdir($dir . '/project', 0700, true);
            try {
                file_put_contents($dir . '/project/composer.json', json_encode($project, JSON_UNESCAPED_SLASHES));
                $env = array_filter(getenv(), static fn (string $k): bool => stripos($k, 'composer') === false, ARRAY_FILTER_USE_KEY);
                $env += ['COMPOSER_HOME' => $dir . '/home', 'COMPOSER_CACHE_DIR' => $dir . '/cache', 'COMPOSER_DISABLE_NETWORK' => '1'];
                $p = proc_open(array_merge($composer, ['install', '--no-plugins', '--no-scripts', '--no-interaction', '--no-progress',
                    '--no-dev']), [1 => ['file', $dir . '/out.txt', 'w'], 2 => ['file', $dir . '/out.txt', 'a']], $pipes,
                    $dir . '/project', $env);
                self::assertIsResource($p);
                $code = proc_close($p);
                $out = (string) file_get_contents($dir . '/out.txt');
                self::assertSame(0, $code, $doc . ': ' . $out);
                $pkg = $dir . '/project/vendor/signalgate/signalgate-oss';
                self::assertFileExists($pkg . '/src/Client.php', $doc);
                foreach (['tests', 'vendor', 'phpunit.xml', '.composer', 'composer.lock'] as $left) {
                    self::assertFileDoesNotExist($pkg . '/' . $left, $doc);
                }
                // A script in the installed project loads that project's
                // autoloader, not this checkout's: it runs there, without a shell.
                $p = proc_open([PHP_BINARY, '-r', "require 'vendor/autoload.php'; echo "
                    . "SignalGate\\Oss\\Constants::PACKAGE_NAME, ' ', class_exists(SignalGate\\Oss\\Client::class) ? 'found' : 'missing';"],
                    [0 => ['pipe', 'r'], 1 => ['file', $dir . '/run.txt', 'w'], 2 => ['redirect', 1]], $pipes, $dir . '/project');
                self::assertIsResource($p);
                fclose($pipes[0]);
                $rc = proc_close($p);
                self::assertSame([0, 'signalgate/signalgate-oss found'], [$rc, (string) file_get_contents($dir . '/run.txt')], $doc);
            } finally {
                self::removeTree($dir);
            }
        }
    }

    /**
     * The command that runs Composer: the one on PATH, through this PHP when
     * it is a PHP script. On Windows, where finds every match (composer, a
     * PHP script, and composer.bat): the PHP script is taken when there is
     * one, else the first match.
     *
     * @return list<string>
     */
    private static function composerBinary(): array
    {
        $found = PHP_OS_FAMILY === 'Windows'
            ? preg_split('/\R/', trim((string) shell_exec('where composer 2>NUL')), -1, PREG_SPLIT_NO_EMPTY) ?: []
            : [trim((string) shell_exec('command -v composer 2>/dev/null'))];
        self::assertNotSame('', $found[0] ?? '', 'the install test needs composer on PATH');
        foreach ($found as $path) {
            $head = (string) file_get_contents($path, false, null, 0, 64);
            if (str_starts_with($head, '#!/usr/bin/env php') || str_starts_with($head, '<?php')) {
                return [PHP_BINARY, $path];
            }
        }
        return [$found[0]];
    }

    private static function removeTree(string $dir): void
    {
        if (!is_dir($dir) || is_link($dir)) {
            @unlink($dir);
            return;
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() && !$f->isLink() ? rmdir($f->getPathname()) : unlink($f->getPathname());
        }
        rmdir($dir);
    }

    /** The User-Agent: the client's name and version first, then PHP's version and the OS as the other clients name it. */
    public function testTheUserAgent(): void
    {
        $os = strtolower(PHP_OS_FAMILY);
        self::assertSame(Constants::SDK_NAME . '/' . Constants::SDK_VERSION . ' (php/' . PHP_VERSION . '; ' . $os . ')',
            Constants::userAgent());
        self::assertSame('signalgate-oss-php', Constants::SDK_NAME);
        self::assertSame(Constants::MAX_ENVELOPE_BYTES + 1, strlen(Constants::oversizedEnvelope()));
    }
}
