from __future__ import annotations

# Identifying constants. SDK_VERSION is the release version of this client,
# the same for every component of a SignalGate Open Source release; the
# User-Agent embeds it, and pyproject.toml carries the same value.
SDK_NAME = "signalgate-oss-python"
SDK_VERSION = "0.1.0-rc.1"  # set by make set-version
API_VERSION = "v1"

# Default configuration values, the same in the Python, Node and Go clients.
DEFAULT_CHECK_TIMEOUT_MS = 3000
DEFAULT_LOG_TIMEOUT_MS = 1000
DEFAULT_LOG_QUEUE_CAPACITY = 10000
DEFAULT_LOG_MAX_RETRIES = 3
DEFAULT_LOG_RETRY_BASE_MS = 200

# The actions a server of this version answers. Only ACTION_BLOCK blocks; an
# action this client does not know (from a later server) is passed through
# verbatim with a warning and does not block.
ACTION_ALLOW = "allow"
ACTION_DRY_RUN_BLOCK = "dry_run_block"
ACTION_BLOCK = "block"
KNOWN_ACTIONS: frozenset[str] = frozenset({ACTION_ALLOW, ACTION_DRY_RUN_BLOCK, ACTION_BLOCK})

# Added to every error for a 401, a 404 or a refused redirect: such an answer
# usually means base_url points at something other than a SignalGate Open
# Source server of this version.
BASE_URL_HINT = "is base_url your SignalGate Open Source server?"

# The most of an answer body the client reads (64 KiB). A longer 2xx answer is
# malformed (check() fails open); a longer 5xx fails open (check) or is
# retried (log) like any 5xx; a longer 3xx or 4xx gives a ServerError with an
# empty code (a redirect keeps REDIRECT_REFUSED).
MAX_ANSWER_BYTES = 64 * 1024

# The longest envelope the server accepts (48 KiB), measured here on the text
# the request body carries: the JSON string's content as this client's
# encoder writes it, escapes included and quotes excluded, in UTF-8 bytes. A
# longer envelope is replaced on the wire by OVERSIZED_ENVELOPE, one byte over
# the bound, which the server answers as an envelope it cannot use (a verdict
# on check, a stored event on log) instead of refusing the whole body.
MAX_ENVELOPE_BYTES = 48 * 1024
OVERSIZED_ENVELOPE = "sgo1." + "A" * (MAX_ENVELOPE_BYTES + 1 - len("sgo1."))

# At most this many distinct envelope_error codes and unknown actions are
# remembered per client for the once-only warnings (past that: no warning),
# so a server sending endless distinct values cannot grow the client's
# memory.
MAX_DISTINCT_VALUES = 32
