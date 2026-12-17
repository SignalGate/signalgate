/**
 * The Node client for a SignalGate Open Source server: `POST /v1/check` and
 * `POST /v1/log`. Public entry; the tests import only from here.
 */

export { Client } from "./client.js";
export type { ClientOptions } from "./client.js";

export { CheckResult, ACTION_ALLOW, ACTION_DRY_RUN_BLOCK, ACTION_BLOCK } from "./result.js";
export type { Action, CheckResultInit } from "./result.js";

export { SignalGateError, ConfigError, TimeoutError, NetworkError, ServerError } from "./errors.js";
export type { Detail, ServerErrorInit } from "./errors.js";

export type {
  Event,
  HttpResponse,
  PostOptions,
  ResponseHeaders,
  Transport,
  Logger,
  LogFields,
} from "./types.js";

export { HttpTransport } from "./httpTransport.js";
export { ConsoleLogger, NoopLogger } from "./logger.js";
export type { ConsoleLike, ConsoleLoggerOptions } from "./logger.js";
export { Metrics } from "./metrics.js";
export type { Labels } from "./metrics.js";

export {
  API_VERSION,
  BASE_URL_HINT,
  MAX_ANSWER_BYTES,
  DEFAULT_CHECK_TIMEOUT_MS,
  DEFAULT_LOG_TIMEOUT_MS,
  DEFAULT_LOG_QUEUE_CAPACITY,
  DEFAULT_LOG_MAX_RETRIES,
  DEFAULT_LOG_RETRY_BASE_MS,
  DEFAULT_FAIL_OPEN,
} from "./constants.js";
export { SDK_NAME, SDK_VERSION, userAgent } from "./useragent.js";
