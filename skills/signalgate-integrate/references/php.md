# PHP

The PHP client of SignalGate Open Source, for Step 4 of
[SKILL.md](../SKILL.md), whose rules this sketch follows. The reference is
the client's
[README](https://github.com/SignalGate/signalgate/blob/main/clients/php/README.md).

## Install

The Composer package is `signalgate/signalgate-oss` and the namespace is
`SignalGate\Oss`. It needs PHP 8.1 or later with `ext-curl` and `ext-json`,
and no other dependency.

- After the first release: `composer require signalgate/signalgate-oss`,
  from Packagist.
- Before it, the package is on no registry: add a checkout's `clients/php`
  as a path repository of the app's `composer.json`, then run
  `composer update signalgate/signalgate-oss`.

  ```json
  {
      "repositories": [
          {"type": "path", "url": "../signalgate/clients/php", "options": {"symlink": false}}
      ],
      "require": {
          "signalgate/signalgate-oss": "@dev"
      }
  }
  ```

## The gate

```php
<?php

declare(strict_types=1);

use SignalGate\Oss\Client;
use SignalGate\Oss\Event;

function signup(Client $client, string $email, string $clientIp, ?string $envelope, ?string $doneEnvelope): bool
{
    // A ServerException (a bad API key, base URL or event) propagates: never an allow.
    $verdict = $client->check(new Event($email, $clientIp, 'signup', envelope: $envelope));
    error_log("signup check {$verdict->checkId}: {$verdict->action}" . ($verdict->failedOpen ? ' (failed open)' : ''));
    if ($verdict->isBlock()) {
        return false; // the app's own refusal
    }
    createAccount($email);
    $client->log(new Event($email, $clientIp, 'signup', envelope: $doneEnvelope));
    return true;
}

$client = new Client((string) getenv('SIGNALGATE_OSS_URL'), (string) getenv('SIGNALGATE_OSS_API_KEY'));
// $clientIp from the framework's trusted-proxy setting
$ok = signup($client, $_POST['email'] ?? '', $clientIp, $_POST['sg_envelope'] ?? null, $_POST['sg_envelope_done'] ?? null);
```

`new Event($userId, $ip, $method, timestamp: …, envelope: …, custom: …)`: a
null or empty envelope is left out. `CheckResult` has the read-only
properties `checkId`, `action`, `envelopeError` and `failedOpen`, and
`isBlock()`.

## The target

```php
$client->log(new Event($phone, $clientIp, 'otp_verified', envelope: $_POST['sg_envelope'] ?? null));
```

## Notes

- PHP runs no background work: `log()` only queues, and `close()`,
  `flush()`, the destructor or the shutdown function delivers the queue.
  Under php-fpm a client lives for one request; call
  `fastcgi_finish_request()` once the response is complete, so the delivery
  does not hold the response. In a long-running process, build one client
  and call `flush()` after each unit of work.
- php-fpm's default `clear_env = yes` hides the environment from the
  workers: set the two variables with the pool's `env[...]` or in the
  framework's configuration.
