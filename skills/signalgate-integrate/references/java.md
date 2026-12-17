# Java

The Java client of SignalGate Open Source, for Step 4 of
[SKILL.md](../SKILL.md), whose rules this sketch follows. The reference is
the client's
[README](https://github.com/SignalGate/signalgate/blob/main/clients/java/README.md).

## Install

The Maven coordinates are `ai.signalgate:signalgate-oss` and the
package is `ai.signalgate.oss`. It needs Java 17 or later and has no
runtime dependency.

- After the first release: depend on `ai.signalgate:signalgate-oss` from
  Maven Central, pinned to the server's release (`X.Y.Z` in the
  `<version>` of a Maven `<dependency>`, or
  `implementation("ai.signalgate:signalgate-oss:X.Y.Z")` in Gradle).
- Before it, the package is on no registry. Build it in a checkout of the
  repository, into the local Maven repository:

  ```sh
  cd clients/java
  mvn -B -s maven-settings.xml install
  ```

  Then depend on it at the version in `clients/java/pom.xml` (`0.0.0`), or
  put the jar that `mvn -B -s maven-settings.xml package` writes on the
  classpath.

## The gate

```java
import ai.signalgate.oss.CheckResult;
import ai.signalgate.oss.Client;
import ai.signalgate.oss.Event;

public final class SignupGate {
    private final Client client; // built once at startup and shared between threads

    public SignupGate(Client client) {
        this.client = client;
    }

    public boolean signup(String email, String clientIp, String envelope, String doneEnvelope) {
        // A ServerException (a bad API key, base URL or event) propagates: never an allow.
        CheckResult verdict = client.check(Event.builder(email, clientIp, "signup").envelope(envelope).build());
        // write verdict.checkId(), action() and failedOpen() to the app's log
        if (verdict.isBlock()) {
            return false; // the app's own refusal
        }
        createAccount(email);
        client.log(Event.builder(email, clientIp, "signup").envelope(doneEnvelope).build());
        return true;
    }
}
```

At startup:

```java
Client client = Client.builder(System.getenv("SIGNALGATE_OSS_URL"), System.getenv("SIGNALGATE_OSS_API_KEY")).build();
```

`Event.builder(userId, ip, method)` takes `.envelope(...)`, `.timestamp(...)`
and `.custom(...)`, then `.build()`; a null or empty envelope is left out.
`CheckResult` has `checkId()`, `action()`, `envelopeError()`, `failedOpen()`
and `isBlock()`. The exceptions are unchecked, under `ClientException`.

## The target

```java
client.log(Event.builder(phone, clientIp, "otp_verified").envelope(envelope).build());
```

## Notes

- `Client` is `AutoCloseable`: call `client.close()` at the server's
  shutdown, or use try-with-resources. No shutdown hook does it for you.
- `check` is synchronous, within 3000 ms by default.
