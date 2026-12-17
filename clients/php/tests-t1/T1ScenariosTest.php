<?php

declare(strict_types=1);

namespace SignalGate\Oss\T1;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignalGate\Oss\Client;
use SignalGate\Oss\Constants;
use SignalGate\Oss\ServerException;
use SignalGate\Oss\Tests\Support\CaptureLogger;
use SignalGate\Oss\Tests\Support\Contract;

/**
 * The T1 runner of this client: every scenario of t1-scenarios.v1.json
 * against a real signalgate serve.
 *
 * The repository's T1 harness (the Go test TestClients_T1, run by make
 * test-clients-t1) boots the server, makes the scenarios' setup (its API
 * key and its rule), resolves each scenario for this client (the server's
 * base URL, the API keys, freshly sealed envelopes, the user_id
 * t1-php-<scenario>) into a file, and runs vendor/bin/phpunit -c
 * phpunit.t1.xml from clients/php with SIGNALGATE_T1_SCENARIOS naming it;
 * afterwards it checks the rows the server stored. The expectations are read here, from the fixture in place.
 *
 * The default suite (phpunit.xml, tests/) never runs this directory. Run
 * without the harness's file, every test fails rather than skips.
 */
final class T1ScenariosTest extends TestCase
{
    public const SCENARIOS_VAR = 'SIGNALGATE_T1_SCENARIOS';
    /**
     * The file this runner appends the name of each completed scenario to
     * (one per line, once every check of the scenario passed); the harness
     * requires every scenario of the fixture there, in its order, so a
     * scenario skipped or left out fails the run.
     */
    public const RESULTS_VAR = 'SIGNALGATE_T1_RESULTS';

    /** @var array<string, \stdClass>|null */
    private static ?array $resolved = null;

    /** @return iterable<string, array{0: int}> */
    public static function scenarios(): iterable
    {
        foreach (Contract::t1()->scenarios as $i => $s) {
            yield Contract::name($s->name) => [$i];
        }
    }

    /**
     * The harness's file: for each scenario of the fixture, in its order,
     * the client's base URL and API key and the event, every directive
     * replaced by its value.
     *
     * @return array<string, \stdClass>
     */
    private static function resolved(): array
    {
        if (self::$resolved !== null) {
            return self::$resolved;
        }
        $path = getenv(self::SCENARIOS_VAR);
        if ($path === false || $path === '') {
            self::fail(self::SCENARIOS_VAR . ' is not set: this runner is started by the T1 harness (make '
                . 'test-clients-t1), which boots a real signalgate serve and resolves the scenarios for it');
        }
        $f = Contract::members(Contract::load($path), $path, ['contract', 'version', 'lang', 'scenarios']);
        if ($f->contract !== 'client-t1-resolved' || $f->version !== 1 || $f->lang !== 'php') {
            self::fail($path . ': not the client-t1-resolved file version 1 for php');
        }
        $names = array_map(static fn (\stdClass $s): string => $s->name, Contract::t1()->scenarios);
        $got = [];
        $out = [];
        foreach ($f->scenarios as $i => $s) {
            $s = Contract::members($s, 'scenarios[' . $i . ']', ['name', 'base_url', 'api_key', 'event']);
            $got[] = $s->name;
            $out[$s->name] = $s;
        }
        if ($got !== $names) {
            self::fail('the resolved scenarios ' . implode(', ', $got) . ' are not the fixture\'s ' . implode(', ', $names));
        }
        return self::$resolved = $out;
    }

    private static function results(): string
    {
        $path = getenv(self::RESULTS_VAR);
        if ($path === false || $path === '') {
            self::fail(self::RESULTS_VAR . ' is not set: the T1 harness names the file of completed scenarios');
        }
        return $path;
    }

    /**
     * The scenario's calls on a fresh client with the default options,
     * closed with a 2 s deadline at once (so a log is delivered by close()
     * itself), then each outcome, the WARNING lines and the two counters
     * after close(), summed over the calls, compared with what the fixture's
     * expectation gives (Contract::counterOutcome()): a log expected sent
     * has no drop, so every one of its calls was sent, and the harness then
     * checks the rows the server stored.
     */
    #[DataProvider('scenarios')]
    public function testScenario(int $i): void
    {
        $sc = Contract::t1()->scenarios[$i];
        $r = self::resolved()[$sc->name];
        $results = self::results();
        $ev = Contract::event($r->event, new \DateTimeImmutable());
        foreach ([$ev->userId, (string) $ev->envelope] as $text) {
            self::assertFalse(str_starts_with($text, '$') || str_contains($text, '$lang'), 'unresolved directive ' . $text);
        }
        self::assertStringStartsWith('t1-php-', $ev->userId);
        $calls = property_exists($sc, 'calls') ? Contract::int($sc->calls) : 1;

        $logs = new CaptureLogger();
        $client = new Client($r->base_url, $r->api_key, logger: $logs);
        $errs = [];
        $first = -1;
        try {
            for ($n = 0; $n < $calls; $n++) {
                if ($sc->call === 'check') {
                    $result = null;
                    $error = null;
                    try {
                        $result = $client->check($ev);
                    } catch (ServerException $e) {
                        $error = $e;
                    }
                    foreach (Contract::checkOutcome($sc->expect, Constants::BASE_URL_HINT, $result, $error) as $e) {
                        $errs[] = 'call ' . ($n + 1) . ': ' . $e;
                    }
                } elseif ($sc->call === 'log') {
                    $client->log($ev);
                } else {
                    self::fail('call ' . $sc->call);
                }
                if ($first < 0) {
                    $first = $logs->count('warning');
                }
            }
        } finally {
            $client->close(2.0);
        }
        $m = $client->metrics();
        foreach (Contract::counterOutcome($sc->expect, $sc->call, $m, $calls) as $e) {
            $errs[] = 'after close(2 s): ' . $e;
        }
        $n = $logs->count('warning');
        if ($sc->call === 'log') {
            $first = $n;
        }
        $errs = array_merge($errs, Contract::warnOutcome($sc->expect->warn ?? null, $first, $n));
        self::assertSame([], $errs, implode("\n", $errs) . "\n" . $logs->text());
        file_put_contents($results, $sc->name . "\n", FILE_APPEND);
    }
}
