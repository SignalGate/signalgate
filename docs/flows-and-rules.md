# Flows and rules

This guide is for whoever decides what SignalGate blocks. It covers flows (the
mining jobs that write rules), the recipe for protecting one step, previews,
the blast-radius guard, going live, manual rules and their priority, and the
`signalgate admin` command line.

The data plane is the [integration guide](integration.md)'s subject, and
running the stack is the [self-hosting guide](self-hosting.md)'s. Every route
used here is in the API document, [`api/openapi.yaml`](api/openapi.yaml).

## How flows and rules fit together

- A **rule** is a set of predicates on one `method` of one tenant, with an
  action (`allow`, `dry_run_block` or `block`) and a priority. Every
  predicate of a rule must match.
- On each `/v1/check` call the server evaluates the rules of the call's
  tenant and method. The highest priority wins. On equal priority the
  stricter action wins: `block` over `dry_run_block` over `allow`. No match
  means `allow`.
- Only `block` blocks. `dry_run_block` is shadow mode: your application
  treats it as allow, and the would-be block is recorded with the check.
- **Auto** rules are written by the worker. **Manual** rules are written by
  you, through the admin API or the CLI.
- A **flow** is a named mining job. It reads the `/v1/log` events of two
  methods: `method`, the step you protect (for example `signup`), and
  `target_method`, the event that shows the step really succeeded (for
  example `signup_verified`). It groups the events by fingerprint field
  values. A group whose conversion is below the flow's
  `conversion_threshold` becomes an auto rule on `method`:

  ```
  conversion(group) = target_method events in the group / method events in the group
  ```

  The group must also hold at least `min_num_el_in_group` events of the two
  methods together. A group with no `method` event never becomes a rule.
- `/v1/check` rows are stored apart and never mined, so verdicts do not feed
  back into what the miners learn.

Two consequences for your integration:

- **Log both steps through `/v1/log`, each with the envelope from the same
  browser.** A target event that your backend logs on its own (a webhook, a
  delivery receipt) has no envelope, so it carries no fingerprint field. It
  lands in the group where every field is missing, and the real browsers'
  groups then look as if they never convert.
- **A check whose envelope is missing or bad meets only the rules on
  request fields.** Its event has no fingerprint field, so the mined rules,
  and any rule that tests a fingerprint field, are not applied to it. A
  rule whose every predicate names a request field (`ip`, `method`,
  `tenant_id`, `user_id`), such as a manual block on an IP or a user, still
  applies. The verdict is the stricter of those rules' verdict and the
  tenant's `invalid_envelope_action`, so an `allow` rule never lowers it.
  The [integration guide](integration.md#envelope_error) covers that
  setting.

## Running the commands

The examples use the CLI on a host: `signalgate admin <command>`. With the
compose stack, run the same command through the `cli` service, which already
has the admin URL and the admin token file:

```sh
docker compose run --rm cli flows list
```

Add `-T` (`docker compose run --rm -T cli …`) when you pipe the output into
another program.

The commands the CLI prints as a next step, such as the go-live line that
ends `flows apply`, follow the form it runs in: `docker compose run --rm cli …`
through the `cli` service, `signalgate admin …` on a host. When you gave
`--tenant`, the next steps of `protect`, `flows` and `rules` carry it, so a
pasted line acts on the same tenant:
`signalgate admin --tenant acme protect live signup`.

On a host, the CLI sends the admin token from `SIGNALGATE_ADMIN_TOKEN`, or
from the file named by `SIGNALGATE_ADMIN_TOKEN_FILE` (not both), to
`--admin-url`, else
`SIGNALGATE_ADMIN_URL`, else `http://127.0.0.1:8081`. It checks the token
offline first: a value that is not an `sga_` admin token with a valid
checksum is refused before any request. Tenant-level commands work on
`--tenant`, default `default`, the tenant `bootstrap init` creates.

The curl examples talk to the admin listener directly. They assume the admin
token is in `SIGNALGATE_ADMIN_TOKEN`. With the compose stack, copy the token
from the `server` container into a file only you can read. The CLI on the
host reads that file; for the curl examples, export the value instead, as
the comment shows:

```sh
umask 077
docker compose cp server:/var/lib/signalgate/app/admin_token ./admin_token
export SIGNALGATE_ADMIN_TOKEN_FILE="$PWD/admin_token"   # the curl lines: export SIGNALGATE_ADMIN_TOKEN="$(cat admin_token)"
```

The token is full admin access: delete the copy when you are done.

Every body is JSON sent with
`Content-Type: application/json`; any other media type gets `415
UNSUPPORTED_MEDIA_TYPE`. Answers are `{"ok": true, "data": …}` or
`{"ok": false, "error": {"code", "message", "request_id", "details"}}`. A
delete answers `204` with no body.

## Protect a step: the standard setup

`protect` is the standard way to protect a step. Give it the step's two
methods, the `method` you protect and the `target_method` that shows the
step succeeded. It creates three flows on that pair, light, medium and
high, all in shadow mode:

```sh
signalgate admin protect --method signup --target signup_verified
```

```
created flow signup-light
created flow signup-medium
created flow signup-high
step signup is protected in shadow mode: its three flows mine rules that answer
dry_run_block and block nothing yet. See what they find with
  signalgate admin protect status signup
and take the step live with
  signalgate admin protect live signup
```

The step is the flows' prefix, which `protect` prints: the method in lower
case with every other run of characters turned into one dash, so
`otp_send` gives the step `otp-send` and the flows `otp-send-light`,
`otp-send-medium` and `otp-send-high`.
[The three flows of a protected step](#the-three-flows-of-a-protected-step)
gives their specs, `--prefix` and what a re-run does.

**Why three flows.** Abuse hides in different ways, and one flow cannot be
fast and deep at once.

- **Light** looks at 5 coarse device fields every 2 minutes. A crude farm,
  one device setup behind many phone numbers, shows up there within minutes
  of its first burst.
- **Medium** looks at 14 fields every 20 minutes. It tells apart a farm that
  copies common hardware but differs in its screen, fonts or language.
- **High** looks at 20 fields, the most one flow can mine, every hour, in
  combinations of up to 7. It finds a farm that varies each value on its
  own but keeps a combination.

Light gives speed against simple attacks; medium and high give depth. The
three share one priority and one action, so a match from any of them
decides. Each has its own blast-radius guard, and all three start in shadow
mode.

In the project's end-to-end run, light learned a new farm about 4 minutes
after it appeared. Only medium and high could tell real users apart from a
farm that shared light's five fields with them.

**See what a step finds.** Without a step, `protect status` lists each step
that has any of the three flows, one row per step:

```sh
signalgate admin protect status
```

| Column | What it shows |
|---|---|
| `STEP` | the step: the prefix of its flows' names |
| `METHOD`, `TARGET` | the flows' `method` and `target_method` |
| `MODE` | `shadow` (every flow enabled at `dry_run_block`), `live` (every flow enabled at `block`), `paused` (every flow disabled), `mixed` (any other combination), or `incomplete` when the step has one or two of its three flows |
| `RULES` | the active rules of the step's flows together |
| `LIGHT`, `MEDIUM`, `HIGH` | each flow's `last_run_status` and its age; `not run yet` before its first run, `-` for a flow the step lacks |

With a step, it shows one row per flow:

```sh
signalgate admin protect status signup
```

| Column | What it shows |
|---|---|
| `FLOW`, `ENABLED`, `ACTION` | the flow's name, `enabled` and `action` |
| `LAST_RUN_STATUS`, `LAST_RUN_AT` | its last run ([run status and metrics](#run-status-and-metrics)) |
| `RULES` | its active rules |
| `BLOCKED_FRACTION` | the share of the run's events its rules would block (`last_run_metrics.prediction_if_block.blocked_fraction`) |

Below the rows it prints the step's settings, one line per step-level field
that its flows share with a value other than the default
(`conversion_threshold 0.005 (default 0.05)`; [tune a step](#tune-a-step)).
Then it names each flow that differs from the recipe in more than its
`action`, `enabled` and the step's settings, and each flow the step lacks;
a field the flows do not share is such a difference, and the `protect`
command it names for a missing flow gives the step's settings as `--set`
values. Then it
prints the next command for the step's mode: `protect live` in shadow
mode, `protect shadow` when live, `protect resume` when paused. When a
flow's last run is `guard_tripped`, `protect live` would be refused, so in
its place it names the flow with its `last_error` and the two ways on:
preview the flow to find the cause (`flows preview <name> --wait`), or go live anyway
(`protect live <step> --force`); the refusal lasts until a later run of
the flow ends with another status. Without a step, each such flow's line and the
two ways on follow the table, for each step in shadow or mixed mode that
has one. A step with none of its three flows exits 1. `-o json` prints
the flows as the server answers them, each with its `active_rules`, and
the step's `settings`, each with its `value` and `default`.

**Shadow first, then live.**

1. `protect` the step. Its flows' rules answer `dry_run_block`: your
   application lets the request through, and the would-be block is
   recorded.
2. After the flows' first runs, read `protect status <step>`. A
   `guard_tripped` run or a high `BLOCKED_FRACTION` needs a look before you
   go live ([the blast-radius guard](#the-blast-radius-guard)); a preview
   (`flows preview <name> --wait`) shows one flow's candidates.
3. Take the step live: `signalgate admin protect live signup` switches its
   three flows to `block` together
   ([going live](#shadow-mode-and-going-live)).
4. Take it back to shadow mode at any time:
   `signalgate admin protect shadow signup`.

**The whole lifecycle of a step**, here the one-time-code step of the
[examples](../examples/README.md) through the compose stack's `cli` service
([running the commands](#running-the-commands)), once your backend logs
`otp_send` and `otp_verified`:

```sh
# Three flows in shadow mode: their rules answer dry_run_block and block nothing.
docker compose run --rm cli protect --method otp_send --target otp_verified
# After their first runs: each flow's last run, its rules and the share it would block.
docker compose run --rm cli protect status otp-send
# Optional: one mining pass that writes nothing: what would the flow block?
docker compose run --rm cli flows preview otp-send-medium --wait
# Take all three live together.
docker compose run --rm cli protect live otp-send
# Back to shadow mode: the rules record matches and block nothing.
docker compose run --rm cli protect shadow otp-send
# Stop mining: the three flows go to shadow mode, then stop.
docker compose run --rm cli protect pause otp-send
# Mine again, in shadow mode; protect live takes the step live again.
docker compose run --rm cli protect resume otp-send
# After a question, delete the three flows and their mined rules; manual rules stay.
docker compose run --rm cli protect delete otp-send
```

Pausing, resuming and deleting a step are in
[Change, pause and delete a flow](#change-pause-and-delete-a-flow).

## The three flows of a protected step

`protect` creates three flows on the same `method` and `target_method` from
the embedded recipe
[`recipes/light-medium-high.yaml`](recipes/light-medium-high.yaml). The
three flows differ only in how fast and how wide they look:

| Flow | `strategy` | `schedule` | `wall_clock_budget` | `included_fields` |
|---|---|---|---|---|
| `<prefix>-light` | `cube` | `2m` | `90s` | 5: `gpu_renderer`, `hardware_concurrency`, `device_memory`, `user_agent_platform`, `timezone` |
| `<prefix>-medium` | `eclat` | `20m` | `15m` | 14: light's 5 plus `webrtc_supported`, `gpu_vendor`, `fonts_count`, `main_language`, `screen_width`, `gpu_webgl2_supported`, `languages_length`, `screen_height`, `connection_rtt` |
| `<prefix>-high` | `eclat` | `1h` | `40m` | 20: medium's 14 plus `battery_charging`, `color_depth`, `max_touch_points`, `ua_data_platform`, `cookie_enabled`, `connection_effective_type` |

- Every other field takes its default, the same for all three. So all three
  start in shadow mode (`dry_run_block`) at priority 20, and `rule_lifespan`
  is 1h, 1h and 1h30m. The step-level fields, `conversion_threshold`,
  `min_num_el_in_group`, `analysis_window`, `max_blocked_fraction` and
  `max_num_rules_flow`, take their defaults too unless `protect --set` gives
  them ([tune a step](#tune-a-step)).
- Each flow's rules carry their own `source_flow`. At equal priority and one
  shared action, a match from any of the three decides.
- Light reacts within minutes on a coarse field set, so its rules are the
  coarsest. The per-flow guard and shadow mode catch an over-broad one before
  you go live.
- A single flow with every default is the minimal alternative: its defaults
  equal the medium flow.

**Flow names.** The flows are named `<prefix>-light`, `<prefix>-medium` and
`<prefix>-high`. The prefix defaults to the method in lower case, with every
run of characters other than `a-z` and `0-9` turned into one dash and no
dash at either end (`Checkout.Pay` gives `checkout-pay`). Pass `--prefix` to
choose it. A flow
name must match `^[a-z0-9-]{3,64}$`.

Without `--prefix`, `protect` and `apply` refuse a `--method` or `--target`
that holds `@`, `://`, `sga_` or `sgk_`, with exit status 2 and the value
printed as `<redacted>`. Such a value may be a URL or a key typed in the
wrong place, and the flow names, which every output line prints, would be
built from it.
With `--prefix` the names come from the prefix, and the pair is sent as
typed and stored as the flows' `method` and `target_method`. The command's
own messages print such a value as `<redacted>`, also where a re-run's
comparison or a server's refusal quotes it; `-o json` prints the flows as
the server answers them, the pair included.

**`--set`.** `--set KEY=VALUE`, repeated, gives all three flows one value
of a step-level field: `conversion_threshold`, `min_num_el_in_group`,
`analysis_window`, `max_blocked_fraction` or `max_num_rules_flow`
([tune a step](#tune-a-step)). A field given twice takes its last value.

```sh
signalgate admin protect --method checkout --target checkout_paid --set conversion_threshold=0.005
```

Any other field is refused with exit status 2. For the fields the recipe
sets per flow (`strategy`, `schedule`, `wall_clock_budget`,
`included_fields`, and `rule_lifespan`, which follows the schedule) the
message points to a recipe of your own with `flows apply`; for `action`
it names `protect live` and `protect shadow`, and for `enabled`
`protect pause` and `protect resume`, the commands that change the step's
mode; for any other field it lists the five fields `--set` takes. A value
out of its field's bounds is refused the same way, and nothing is sent.
`analysis_window` is refused that way only when it is not above 0: its
upper bound is the server's `CH_RETENTION_DAYS`, which only the server
knows.

**Re-running `protect`.** `protect` sends one ordinary flow create per
flow, in the recipe's order, and tries every flow even when one fails. A
re-run keeps each flow's mode, which is where it differs from `flows apply`.
The recipe it compares each flow with holds the command line's `--set`
values, and the defaults for the step-level fields it does not give:

- A flow that exists and equals the recipe (with the defaults the server
  applies) is reported `unchanged flow <name>` and counts as applied. So a
  re-run with the step's `--set` values again is unchanged.
- A flow that differs from the recipe only in `action` or `enabled` (you
  took it live or paused it) is reported `unchanged flow <name> (live)` or
  `(paused)`, and counts as applied too. So a re-run never fails on it, and
  never takes a live step back to shadow mode.
- A flow that differs in any other member (you edited it, or the `--set`
  values differ from the stored ones) is a failure that names each
  differing member with both values (a value that holds `@`, `://`, `sga_`
  or `sgk_` prints as `<redacted>`). When a step-level field differs, the
  line ends
  `(give the same --set values to keep the step's settings; --replace without them puts the defaults back)`.
- `--replace` puts the recipe's values back in such a flow (a full `PUT`)
  and keeps its `action` and `enabled`. It writes the `--set` values of its
  own command line: the stored ones are not kept, so a step-level field
  that `--replace` is not given goes back to its default. The method cannot
  change.
- Any failure ends with `N of M flows were not applied` and exit status 1.
- The one exception, to trying every flow and to that line: when
  `--set analysis_window` is above the server's bound, the server refuses
  the light flow, the first one, and `protect` prints
  `analysis_window is above this server's bound (CH_RETENTION_DAYS); no other flow was tried`
  and exits 1.

### Tune a step

The recipe sets how fast and how wide each flow looks. Five other fields
decide what the step's flows read, which groups become rules and when the
guard stops a run, and `protect --set` gives each one to all three flows.
Their defaults and bounds are in
[the defaults block](ARCHITECTURE.md#321-flow-defaults-and-bounds).

| Field | When to change it |
|---|---|
| `conversion_threshold` | lower it below the step's natural conversion for a step that converts low by nature, such as a checkout or a first purchase; otherwise every run trips the guard on `base_conversion` |
| `min_num_el_in_group` | raise it for a high-traffic step whose rules catch small, noisy groups |
| `analysis_window` | lengthen it for a low-traffic step, so a run reads enough events; the server's `CH_RETENTION_DAYS` bounds it |
| `max_blocked_fraction` | raise it only for a step where more than 20% of the traffic is abuse: it is [the guard's](#the-blast-radius-guard) bound |
| `max_num_rules_flow` | lower it to cap how many rules one run of a flow writes |

Try a value on one flow first with a preview, which stores no rule:

```sh
signalgate admin flows preview signup-medium --set conversion_threshold=0.005 --wait
```

To change a protected step's values, run `protect` again with `--set` and
`--replace`. `--replace` writes only the `--set` values it is given, so
give every setting of the step again: one left out goes back to its
default.

```sh
signalgate admin protect --method signup --target signup_verified \
  --set conversion_threshold=0.005 --set analysis_window=168h --replace
```

### The advanced form: `flows apply` and your own recipe

`flows apply` creates a recipe's flows as `protect` does, with the same
names, `--prefix` and refusals: the embedded recipe with
`--recipe light-medium-high`, or a recipe of your own with `--recipe-file`.

```sh
signalgate admin flows apply --recipe light-medium-high --method signup --target signup_verified
```

```
created flow signup-light
created flow signup-medium
created flow signup-high
these flows run in shadow mode (dry_run_block); take them live together with
  signalgate admin flows action signup-light signup-medium signup-high block
```

**Re-running `apply`.** `apply` sends one ordinary flow create per flow, in
the recipe's order, and tries every flow even when one fails.

- A flow that exists and equals the recipe (with the defaults the server
  applies) is reported `unchanged flow <name>` and counts as applied.
- A flow that exists and differs (for example, you took it live, paused it
  or edited it) is a failure that names each differing member with both
  values (a value that holds `@`, `://`, `sga_` or `sgk_` prints as
  `<redacted>`).
- `--replace` replaces such a flow with the recipe's (a full `PUT`). That
  also undoes what you changed: **a flow you took live goes back to shadow
  mode**, and a paused flow is enabled again. The method cannot change.
- Any failure ends with `N of M flows were not applied` and exit status 1.

**Your own recipe.** `--recipe-file PATH` reads a recipe of your own. The
format is strict:

- `name` and each `suffix` are lower-case letters, digits and dashes, and no
  suffix repeats;
- `version` is 1;
- there is at least one flow, and each has a `spec`;
- a spec may not set `name`, `tenant_id`, `method` or `target_method`;
- an unknown key is refused.

Each `spec` holds flow spec fields. The server validates each flow when it
is created.

```yaml
name: otp-two-speed
version: 1
description: A fast cube flow and one slower eclat flow for an OTP step.
flows:
  - suffix: fast
    spec:
      strategy: cube
      schedule: 2m
      wall_clock_budget: 90s
      included_fields: [gpu_renderer, hardware_concurrency, user_agent_platform, timezone]
  - suffix: wide
    spec:
      schedule: 30m
```

```sh
signalgate admin flows apply --recipe-file otp-two-speed.yaml --method otp.send --target otp.verified
# created flow otp-send-fast
# created flow otp-send-wide
```

## Flows

Creating flows one by one is the advanced path; `protect` creates the
standard set ([Protect a step](#protect-a-step-the-standard-setup)).

### Create a flow

Only `name`, `method` and `target_method` are required:

```sh
signalgate admin flows create signup --method signup --target signup_verified
```

```sh
curl -sS http://127.0.0.1:8081/admin/v1/tenants/default/flows \
  -H "Authorization: Bearer $SIGNALGATE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"signup","method":"signup","target_method":"signup_verified"}'
```

- A new flow is enabled and in shadow mode (`action: dry_run_block`).
  `--disabled` creates it paused (`"enabled": false`).
- `--set KEY=VALUE` sets any other spec field. The value is JSON when it
  parses as JSON, else a string; `included_fields` also takes a
  comma-separated list. Durations are Go durations such as `90s`, `20m` or
  `1h30m`; there is no day unit, so four days is `96h`.

  ```sh
  signalgate admin flows create signup-fast --method signup --target signup_verified \
    --set strategy=cube --set schedule=5m \
    --set included_fields=gpu_renderer,hardware_concurrency,timezone
  ```

- `--file PATH` sends a whole create body (`-` reads stdin). The body is
  flat, as in the curl example, or nested as `{"name", "enabled", "spec"}`,
  the form an export carries.
- `method` and `target_method` are at most 128 characters, are trimmed, and
  must differ. They are matched exactly: a rule on `signup` never applies to a
  check sent as `Signup`.

A spec outside its bounds is refused with `400 VALIDATION_FAILED`, with one
detail per problem (`field`, `issue`, `message`). A field in
`included_fields` that flows may not mine gives `400 FIELD_NOT_MINABLE`. A
key the spec does not have (a misspelt `conversion_treshold`) is refused as
`unknown_field`, so it never silently takes its default. A name the tenant
already uses is `409 CONFLICT`. The CLI prints each detail on its own line,
as `  - field: issue: message`.

### Spec fields

The defaults and bounds of every field are in one place, the
[defaults block of the architecture document](ARCHITECTURE.md#321-flow-defaults-and-bounds).
What each field does:

| Field | What it controls |
|---|---|
| `strategy` | the miner: `eclat` (in the worker's memory) or `cube` (one ClickHouse `GROUP BY CUBE` query) |
| `schedule` | how often the flow runs |
| `wall_clock_budget` | how long one run may mine; saving and publishing get 20s more, so `wall_clock_budget` + 20s must stay below `schedule` |
| `included_fields` | the fingerprint fields the flow groups events by |
| `rule_lifespan` | how long a mined rule lives after the last run that mined it |
| `analysis_window` | how far back a run reads events |
| `conversion_threshold` | a group below this conversion becomes a rule; the guard also compares the whole window's conversion with it |
| `min_num_el_in_group` | the smallest group, in events of both methods, that can become a rule |
| `max_itemset_size` | the most fields one rule combines |
| `max_divisions_per_field` | the most buckets ECLAT groups one field's values into; a bucket of several values becomes an `in` predicate (CUBE ignores it) |
| `inner_pool_size` | ECLAT's search workers (no more than `GOMAXPROCS`) |
| `max_num_rules_flow` | the most rules one run mines |
| `max_blocked_fraction` | the guard's bound on the share of loaded events the rules would block |
| `action` | the action of the flow's rules: `dry_run_block` (shadow) or `block` |
| `priority` | the priority of the flow's rules, 0 to 1000 |

`wall_clock_budget` and `rule_lifespan` default from `schedule`, so setting
only `schedule` keeps a valid spec. A `cube` flow gets no default field set:
it must list its `included_fields`, at most 8.

### Choosing fields and a strategy

`signalgate admin fields` lists the field table: each field's name, type,
whether flows may mine it, and its range where it has one. `languages` and
`webrtc_local_ips` are not minable; a flow that lists one is refused with
`FIELD_NOT_MINABLE`.
The request fields `ip`, `method`, `tenant_id` and `user_id` are for manual
rules only.

- **`eclat`** loads the window's events into the worker and searches them in
  memory, on up to 20 fields. A load over the worker's row cap
  (`MAX_DATASET_ROWS`, or a cap derived from `GOMEMLIMIT`) is sampled by
  user, both methods alike; the run's metrics then say `capped: true` and
  give the `sample_rate`. Sizing the worker is in the
  [self-hosting guide](self-hosting.md).
- **`cube`** mines inside ClickHouse with one `GROUP BY CUBE` query (and one
  count query for its metrics) over at most 8 fields. It is not sampled. Its
  rules are not minimal: a group that is constant on more fields than
  `max_itemset_size` (a replayed fingerprint, say) can give several rules
  over the same events, and each counts toward `max_num_rules_flow`.

The worker mines at most `MAX_CONCURRENT_MINES` (default 2) runs and
previews at a time. A run that waits for a slot does not spend its budget
while it waits.

### What a run does

- **First run.** Every flow write tells the worker through Valkey, so it
  reconciles at once. It also reconciles every 10s, which picks up a lost
  message. A flow created or enabled less than two minutes ago runs on that
  reconcile. Later runs follow `schedule`, at a fixed offset per flow, so
  flows with the same schedule do not all start together.
- **Mining.** The run reads the last `analysis_window` of events for both
  methods and mines under `wall_clock_budget`. A run cut short by its budget
  keeps the rules it found so far.
- **The guard.** Before anything is written, the
  [blast-radius guard](#the-blast-radius-guard) checks the run's metrics.
- **Saving.** In one transaction the worker reads the flow row and writes
  the rules with the flow's current `action` and `priority`; if the flow was
  paused or deleted meanwhile, nothing is written. Each rule
  expires `rule_lifespan` after the run. A rule mined again keeps its id, and
  its expiry moves to the later of the two. Expired auto rules are deleted
  after the run; the server stops matching a rule at its expiry without
  waiting for that.
- **Publishing.** The run tells every server through Valkey to reload the
  rules of `tenant:method`. Each server also reloads every rule every
  60s, which covers a lost message.

A rule that later runs do not mine again stays in force until its
`rule_lifespan` ends.

Run exactly one worker per deployment: nothing coordinates two.

### Run status and metrics

`signalgate admin flows get <name>` shows the last run first:
`last_run_status`, `last_error`, `last_run_at` and `last_run_metrics`.
`flows list` shows each flow's status in a table.

| `last_run_status` | Meaning |
|---|---|
| `ok` | the run mined rules and saved them |
| `zero_rules` | the run mined no rule |
| `guard_tripped` | the guard refused the run: none of its rules was stored, and `last_error` says why; after a trip on `blocked_fraction` alone, the rules it mined again were extended ([the guard](#the-blast-radius-guard)) |
| `timeout` | the budget ran out before the run found a rule, or during one of its ClickHouse queries; nothing was saved |
| `error` | the run failed; `last_error` says why |
| `invalid` | the stored spec no longer validates (for example after `CH_RETENTION_DAYS` was lowered); the flow does not run and loses its rules as on a pause |

A run that is discarded writes no status. That happens when its flow is
paused or deleted while it runs, when a change of `schedule` or `strategy`
restarts the flow's runner, and when the worker stops.

`last_run_metrics` is written by runs that end `ok`, `zero_rules` or
`guard_tripped`. After `error`, `timeout` or `invalid` it keeps the previous
values, so compare its `computed_at` with `last_run_at`.

| Member | Meaning |
|---|---|
| `computed_at`, `strategy`, `analysis_window` | when the run mined, with which strategy, over which window |
| `prediction_method` | `bitmap` (ECLAT) or `ch_replay` (CUBE, one follow-up count query) |
| `rows_total` | events loaded, both methods together |
| `events_by_method` | the event count of each method |
| `base_conversion` | target events / method events over the whole load |
| `rules_mined` | rules the run emitted |
| `prediction_if_block.blocked_events`, `.blocked_fraction` | events at least one mined rule matches, as a count and as a share of `rows_total` (0 when nothing was loaded) |
| `prediction_if_block.survivor_conversion` | the conversion of the events no mined rule matches |
| `prediction_if_block.conversion_uplift` | `survivor_conversion` − `base_conversion` |
| `sample_rate`, `capped` | 1 and `false` for a whole load; 1/k and `true` for a sampled ECLAT load |

A ratio whose denominator is 0 is `null`. The counts of a sampled load are
the sample's, not rescaled.

`signalgate doctor` checks flows too: an `invalid` flow or an
`analysis_window` longer than the ClickHouse retention is an error, and a
flow whose last load was capped, or used more than 80% of the worker's row
cap, is a warning. See [troubleshooting](troubleshooting.md).

### Change, pause and delete a flow

- **Pause and resume:** `signalgate admin flows disable <name>` and
  `flows enable <name>` (`PATCH {"enabled": false}` and `true`). Pausing
  changes only the flow row. On its next reconcile the worker stops the
  flow's runner, deletes the flow's auto rules and tells the servers to
  reload. **If no worker is running, nothing removes those rules**, and they
  match until they expire. A resumed flow runs at once and mines its rules
  again; a rule that comes back keeps its old id.
- **Pause and resume a protected step:** `protect pause <step>` and
  `protect resume <step>` act on the step's three flows. The worker does
  not always delete a paused flow's rules: not when no worker runs, not
  when it restarts while the flow is paused (a worker that starts never
  loads a paused flow), and not when the delete fails. So `pause` takes
  each flow to shadow mode as it stops it: one
  `PATCH {"action": "dry_run_block", "enabled": false}` per flow sets the
  action of the flow's rules and stops the flow in one transaction, and
  the rules it leaves only record matches, never block.

  ```sh
  signalgate admin protect pause signup
  ```

  ```
  flow signup-light: paused (dry_run_block)
  flow signup-medium: paused (dry_run_block)
  flow signup-high: paused (dry_run_block)
  step signup is paused: it mines nothing, and the rules it has left
  only record matches until the worker deletes them or they expire
  resume it with
    signalgate admin protect resume signup
  ```

  `resume` starts each paused flow in shadow mode
  (`PATCH {"enabled": true, "action": "dry_run_block"}`), even one that a
  `protect live` switched to `block` while it was paused, and leaves a
  running flow as it is. Each resumed flow mines at once; take the step
  live again with `protect live <step>`. A flow the step lacks is named,
  the others are acted on, and the command exits 1.
- **Roll back without pausing:** `flows action <name> dry_run_block` keeps
  the flow mining and stops it blocking at once. See
  [Shadow mode and going live](#shadow-mode-and-going-live).
- **Delete:** `signalgate admin flows delete <name>` (`DELETE`). One
  transaction deletes the flow's auto rules and the flow, its preview
  included, so it does not need the worker. The servers reload every rule.
- **Delete a step:** `protect delete <step>` deletes a protected step's
  three flows and their mined rules. Manual rules stay, and so do the
  events your application logged. It lists each flow with its active rules
  and asks before it deletes; `--yes` skips the question, as a script
  needs: without a terminal to ask on, it deletes nothing and exits 1. It
  switches every flow to shadow mode (`PATCH {"action": "dry_run_block"}`)
  before it deletes any, and deletes only a flow it switched: a flow whose
  delete then fails is left in shadow mode, and a flow it cannot switch is
  not deleted and keeps its action. Either is named on stderr, and the
  command exits 1. A flow the step lacks is skipped.

  ```sh
  signalgate admin protect delete signup
  ```

  ```
  flow signup-light: 4 active rules
  flow signup-medium: 2 active rules
  flow signup-high: 0 active rules
  delete step signup: these 3 flows and their 6 active mined rules? manual rules stay. [y/N] y
  deleted flow signup-light and its 4 active mined rules
  deleted flow signup-medium and its 2 active mined rules
  deleted flow signup-high and its 0 active mined rules
  step signup is deleted; manual rules are kept
  ```
- **Replace the spec:** `PUT /admin/v1/tenants/{tenant}/flows/{name}` is a
  full replace through the same defaults and validation as a create: a field
  the body leaves out goes back to its default, and `enabled` is required.
  The CLI has no edit command; read the flow, change it and send it back:

  ```sh
  signalgate admin flows get signup-medium -o json \
    | jq '{name, enabled, spec: (.spec + {conversion_threshold: 0.01})}' > signup-medium.json
  curl -sS -X PUT http://127.0.0.1:8081/admin/v1/tenants/default/flows/signup-medium \
    -H "Authorization: Bearer $SIGNALGATE_ADMIN_TOKEN" \
    -H "Content-Type: application/json" --data-binary @signup-medium.json
  ```

  A `PUT` that changes `action` takes the go-live path below: the flow's
  live rules get the new action at once. Every other change, `priority`
  included, reaches the rules only when a later run saves them. A rule that
  no run mines again keeps its old priority until it expires.
- **`method` is fixed at create.** A `PUT` with another method is `400
  VALIDATION_FAILED` with issue `immutable` on `method`, because auto rules
  belong to their `tenant:method`. To protect another step, create a new
  flow and delete the old one. `target_method` can change.

`analysis_window` may not exceed `CH_RETENTION_DAYS` days (default 30; 90
days when it is 0). The server and the worker both check it, so give them
the same value (compose does); then a flow the API stores is never refused
by the worker. A stored flow that no longer fits after the setting is
lowered becomes `invalid` and loses its rules; shorten its window to bring
it back.

## Preview

A preview asks the worker for one mining pass of a flow, enabled or paused,
optionally with some spec fields changed. It never writes a rule, never
tells the servers to reload and never changes the flow's `last_run_*`.

```sh
signalgate admin flows preview signup-medium --set conversion_threshold=0.01 --wait
```

With `--wait` the CLI polls every second until the pass ends, for at most
`--wait-timeout` (default 30m). Its summary line reads, for example:

```
would mine 12 rules · block 8.3% of signup and signup_verified events · conversion 31.0% → 34.4%
```

The whole output gives:

- the status, the override and any error;
- the summary line: the rules the pass would mine, the share of the loaded
  events of both methods they would block, and the conversion before and
  after (the run metrics' `base_conversion` and `survivor_conversion`);
- the guard's verdict when it would trip, and a note when the pass ran out of
  its budget;
- the 10 strongest candidate rules with their support, conversion and
  predicates.

`-o json` prints the whole preview. Its `result` holds the pass's run
metrics, the guard's verdict, `candidates_total` and up to 50 candidate
rules, the lowest conversion first.

Without `--wait` the command only files the request. `flows preview <name>
--last` reads the latest preview without a new request.

```sh
curl -sS -X POST http://127.0.0.1:8081/admin/v1/tenants/default/flows/signup-medium/preview \
  -H "Authorization: Bearer $SIGNALGATE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"override":{"conversion_threshold":0.01}}'
curl -sS http://127.0.0.1:8081/admin/v1/tenants/default/flows/signup-medium/preview \
  -H "Authorization: Bearer $SIGNALGATE_ADMIN_TOKEN"
```

- The `POST` answers `201` with the pending preview. Its body may be empty
  (no override). `GET` answers `404 NOT_FOUND` with "the flow has no preview"
  until there is one.
- The status is `pending`, then what a scheduled run with that spec would
  end with: `ok`, `zero_rules`, `guard_tripped`, `timeout`, `error` or
  `invalid`. Only the first three carry a result; `--wait` exits 1 on the
  others.
- **An override replaces exactly the fields it names and derives nothing
  again.** A new `schedule` keeps the stored `wall_clock_budget`, so the
  override may need both. `name`, `tenant_id` and `method` cannot be
  overridden; `target_method` can, which is a quick way to test a target
  spelling. The flow with the override must pass the same validation as a
  stored flow, or the request is refused at once with details.
- A flow keeps one preview. A new request replaces it, and the worker drops a
  pass still running for the old one; `--wait` then exits 1 with "a newer
  preview request … replaced this one".
- A preview takes a `MAX_CONCURRENT_MINES` slot like a run, and it runs even
  while the flow's own run is mining. Outcomes are counted in
  `worker_previews_total{outcome}`.
- A good way to start a flow: create it with `--disabled`, preview it with
  `--set` overrides until the result looks right, write those values into
  the flow (a `PUT`, or delete the paused flow and create it again), then
  `flows enable` it.

## The blast-radius guard

Every scheduled run checks its metrics after mining and before writing
anything. It stores **none** of its rules and ends `guard_tripped` when
either holds:

- `base_conversion < conversion_threshold`. The whole window converts below
  the threshold. That usually means a misspelt `target_method`, or target
  events that are never stored: not logged, or logged with a reused,
  expired or future-dated envelope, which `/v1/log` accepts but does not
  store. Every group is then "below the threshold", and the rules would
  block nearly everyone. A step that converts this low by nature (a
  checkout that 2% of visitors complete, say) trips it too: give its flows
  a `conversion_threshold` below the step's conversion. So does a flood of
  events that do not convert, once it is large enough to pull the whole
  window below the threshold.
- `prediction_if_block.blocked_fraction > max_blocked_fraction` (default
  0.2). The mined rules would block more than that share of the events the
  run loaded, both methods together. Target events logged without an
  envelope trip this one: they are stored, but in the group of events with
  no browser fields, so every browser group looks as if it never converts.

Details:

- Both comparisons are strict: a value equal to its bound passes.
- A `null` `base_conversion` (no `method` event in the window) never trips
  the first condition, and neither does a `conversion_threshold` of 0.
- The guard does not depend on the rule count. A run that mined no rule but
  whose base conversion is below the threshold is `guard_tripped`, not
  `zero_rules`, so a misspelt target shows before anyone goes live.
- A tripped run stores no rule and deletes no expired rule. Rules from
  earlier runs stay in force until they expire.
- When `blocked_fraction` is the only condition that held, the run still
  extends the flow's rules that it mined again (the same predicates). Each
  one's expiry moves to `rule_lifespan` from now, but never past 24 hours
  after the rule was last saved, and never earlier than it was. So while
  the window's `base_conversion` stays at or above `conversion_threshold`,
  the rules a flow earned before a flood that pushes its runs over
  `max_blocked_fraction` stay up to 24 hours after their last save, not one
  `rule_lifespan` (an hour for the recipe's light and medium flows). Trips
  alone never keep a rule longer than that.
  - A rule is saved by every run that stores it, and by every change of the
    flow's action (going live, `?force=true` included, or a rollback), so a
    change of action starts the 24 hours again.
  - Only the expiry changes. A rule that expired or was deleted is not
    brought back, and rules the run did not mine again are left alone.
  - An ECLAT rule may not count as mined again when a flood changes how a
    field is bucketed. ECLAT splits a field with more values than
    `max_divisions_per_field` into buckets of about equal frequency on
    every run. A flood moves the edges of an `in` predicate's bucket, and
    when a field gains values, or a value that filled a bucket alone no
    longer does, an `equal` predicate can become an `in`. A `missing`
    predicate stays as it is, and so does every CUBE rule.
  - When a rule's expiry moved, the servers are told to reload, as after a
    save. If the write fails, the worker logs it at `error`, the run stays
    `guard_tripped`, and the next run tries again. If the flow was paused
    or deleted, or the worker stopped, during the write, nothing is
    extended, and the run still ends `guard_tripped`.
  - A trip on `base_conversion`, alone or with `blocked_fraction`, extends
    nothing: it usually means the target is misspelt or not stored, and the
    rules of earlier runs may be just as wrong.
  - A flood lowers `base_conversion` as well, because its events do not
    convert. One large enough to pull it below `conversion_threshold`
    trips both conditions, so it extends nothing, and the rules earned
    before it lapse within one `rule_lifespan`. For a step that converts at
    twice its threshold, that takes a flood about as large as the rest of
    the window, and the closer a step converts to its threshold, the
    smaller the flood it takes.
- `last_error` names every condition that held, with the run's value and the
  flow's bound. The metrics are written as for any run.
- Trips are counted in the worker's
  `worker_guard_tripped_total{tenant,flow,reason}`, once per run, with
  `reason` the first condition that held: `base_conversion` or
  `blocked_fraction`. The extensions are counted in
  `worker_guard_extensions_total{tenant,flow,result}`, `ok` or `error`.
- A preview reports whether the guard would trip, in its result's `guard`,
  but writes no rule either way.

**While the last run is `guard_tripped`, going live is refused** with `409
GUARD_TRIPPED`. Its one detail, on `action`, is the stored `last_error`.

- `PATCH {"action": "block"}` (`flows action … block`) is refused whenever
  the last run tripped, even if the flow is already at `block`.
- A `PUT` is refused only when it changes the action to `block`, so you can
  fix the spec of a live flow that tripped.
- `?force=true` (`flows action … block --force`) goes live anyway.
- `protect live <step>` reads the step's three flows first and switches
  none while one of them is tripped
  ([going live](#shadow-mode-and-going-live)); `protect live <step> --force`
  goes live anyway.
- A rollback to `dry_run_block`, and pausing or resuming, are never refused.
- The refusal reads only the last run's status. Once a later run ends with
  any other status, going live is allowed again.

To clear a trip, find the cause (preview with `--set target_method=…`, or
with a lower `conversion_threshold`, to test a fix), change the flow, and
wait for a run that passes.

## Shadow mode and going live

New flows start in shadow mode: their rules are mined, stored and evaluated
like live ones, `/v1/check` answers `dry_run_block`, your application allows
the request, and the check is recorded with the rules that matched. Review
what the flows would block before you go live:

- `signalgate admin flows get <name>` for the run metrics, and `flows preview`
  for the candidates;
- `signalgate admin rules list --flow <name>` for the rules a flow holds now;
- `signalgate admin explain <check_id>` for one check: its verdict, each
  matched rule with its current definition, and the values the event had;
- the server's `check_requests_total{verdict="dry_run_block"}` (it also
  counts checks whose envelope was missing or bad while the tenant's
  `invalid_envelope_action` is `dry_run_block`). Compose does not publish
  the metrics port: scrape it from a container on the `signalgate`
  network, as the self-hosting guide's [Metrics](self-hosting.md#metrics)
  shows;
- the ClickHouse queries of [`analytics.sql`](analytics.sql), which take a
  flow's rule ids from `signalgate admin rules list --flow <name> -o json`.

Go live with one command per step: `protect live <step>` switches the
step's three flows to `block` together.

```sh
signalgate admin protect live signup
```

```
flow signup-light: action block
flow signup-medium: action block
flow signup-high: action block
step signup is live: a match of any of its three flows blocks
```

- Each flow is one `PATCH {"action": "block"}`. One transaction changes the
  flow's spec and then the action of the flow's live auto rules, and the
  servers reload the affected `tenant:method` at once. The change does not
  wait for the next run.
- A run in flight cannot write the old action back: the worker reads
  `action` from the flow row when it saves.
- Before any `PATCH`, `protect live` reads the step's flows. When a
  flow's last run is `guard_tripped`, it switches no flow and exits 1: it
  prints each such flow with its `last_error`, says no flow was switched
  and names the two ways on, preview the flow to find the cause
  (`flows preview <name> --wait`), or go live anyway
  (`protect live <step> --force`); the refusal lasts until a later run of
  the flow ends with another status. `--force` skips this read.
- Every flow is tried. A refused one, or one the step lacks, is printed,
  and the command exits 1. A `GUARD_TRIPPED` refusal (a run that tripped
  after the read) adds a hint: preview the flow, or pass `--force` to go
  live anyway. When `protect live` switched some flows and
  not others, it names the ones it switched and `protect shadow <step>`,
  which takes the step back to shadow mode.
- Roll back the same way: `protect shadow <step>` takes the three flows
  back to `dry_run_block` (`step signup is back in shadow mode`).
- A paused flow (`enabled` false) mines no new rules, so the step is
  neither live nor in shadow mode until you start it (`protect status`
  shows it `mixed`, or `paused`). The action still reaches the auto rules
  the paused flow has left: they answer `block` (or `dry_run_block`) until
  the worker deletes them or they expire, and with no worker running
  nothing deletes them (see
  [Change, pause and delete a flow](#change-pause-and-delete-a-flow)).
  When a flow answers `enabled` false, the closing lines say the step's
  flows are set to `block` (or `dry_run_block`), name the paused ones and
  say this of their rules, and end with the command that starts them:
  `protect resume <step>` when every flow of the step is paused (it starts
  them in shadow mode, so `protect live` comes after it), else the
  `flows enable` command that starts one.
- For a single flow, `flows action <name>... block|dry_run_block [--force]`
  does the same for the flows you name.
- A flow that has not run yet has no tripped guard, so nothing stops you
  taking it live before its first run. Wait for that run and read its
  metrics first.

```sh
curl -sS -X PATCH http://127.0.0.1:8081/admin/v1/tenants/default/flows/signup-medium \
  -H "Authorization: Bearer $SIGNALGATE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action":"block"}'
```

## Manual rules

### Add a rule

```sh
signalgate admin rules add --method signup --action allow --priority 200 \
  --pred ip=mask:203.0.113.0/24 --description "office network"
```

```sh
curl -sS http://127.0.0.1:8081/admin/v1/tenants/default/rules \
  -H "Authorization: Bearer $SIGNALGATE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"method":"signup","action":"allow","priority":200,"description":"office network",
       "predicates":{"ip":{"operator":"mask","value":"203.0.113.0/24"}}}'
```

- `method`, at least one predicate, `action` (`allow`, `dry_run_block` or
  `block`) and `description` are required. The description says why the rule
  exists: at most 1024 characters.
- `priority` is 0 to 10000, default 100.
- `expires_at` (optional) is an RFC 3339 time in the future, such as
  `2030-01-31T12:00:00Z`. The engine stops matching the rule then.
- A rule is created enabled. `rules add --file PATH` sends a whole create
  body.
- **A manual rule may name any method, whether or not a flow mines it.**
  For example, a block on `login` works with no `login` flow. The method is
  matched exactly, as the data plane receives it.
- Every rule write tells every server, through Valkey, to reload that
  `tenant:method` at once.

### Predicates

A rule holds at most one predicate per field, on a field of the field table
or a request field (`ip`, `method`, `tenant_id`, `user_id`).

| Operator | Matches when the field's value… | API shape | `--pred` |
|---|---|---|---|
| `equal` | equals `value`, ignoring case | `{"operator":"equal","value":"…"}` | `F=equal:V` |
| `in` | equals one of `values`, ignoring case (1 to 1000 values) | `{"operator":"in","values":["…","…"]}` | `F=in:A,B` or `F=in:["A","B"]` |
| `prefix` | starts with `value`, ignoring case | `{"operator":"prefix","value":"…"}` | `F=prefix:V` |
| `mask` | is an IP address inside the CIDR `value` | `{"operator":"mask","value":"198.51.100.0/24"}` | `F=mask:198.51.100.0/24` |
| `regex` | matches the RE2 pattern `value`, unanchored and case-sensitive | `{"operator":"regex","value":"…"}` | `F=regex:V` |
| `gt`, `lt` | parses as a number greater or less than `value` | `{"operator":"gt","value":"8"}` | `F=gt:8` |
| `missing` | is absent: null, empty or an empty array | `{"operator":"missing"}` | `F=missing` |

- Every operator except `missing` fails on an absent field.
- A rule whose every predicate is on a request field also applies to a
  check whose envelope is missing or bad, and can only make its verdict
  stricter. A rule that also tests a fingerprint field is not applied to
  such a check.
- An empty value is refused: an absent value is the operator `missing`.
- An `ip` value of `equal` and `in` is stored in its canonical form
  (`::ffff:192.0.2.4` is stored as `192.0.2.4`), as the request `ip` is. A
  `mask` is stored as its masked prefix, and an IPv4-mapped prefix of 96 bits
  or more as the IPv4 prefix it covers, so one rule covers both forms that
  dual-stack servers report.
- A predicate in another shape, on an unknown field, or one that does not
  compile (a pattern RE2 refuses, a bound that is not a finite number) is
  `400 INVALID_PREDICATE`, with a detail on `predicates.<field>`. Other bad
  members are `400 VALIDATION_FAILED`, listing every detail.

### Priority and resolution

- The highest priority wins. On equal priority the stricter action wins:
  `block`, then `dry_run_block`, then `allow`.
- A flow's priority, and so its rules', is 0 to 1000, default 20.
- A manual rule's priority is 0 to 10000, default 100. The manual range goes
  beyond every flow's, so a manual `allow` can always be placed strictly
  above any auto rule.
- The defaults already put a manual rule (100) above a flow's rules (20).
- An `allow` needs a strictly higher priority than the block it must beat:
  at equal priority the block wins.

### Fix a false positive

Add a manual `allow`. A mined rule cannot be deleted (`409
RULE_AUTO_READONLY`), and the flow's next run would mine it again anyway.
`rules allow --like` starts from the rule that blocked:

```sh
signalgate admin explain <check_id>              # which rules matched
signalgate admin rules allow --like <rule id>    # an allow with that rule's method and predicates
```

- The new rule copies the method and every predicate of `<rule id>`, so it
  allows exactly the events that rule matches. It allows the whole group the
  mined rule matched, the farm's bots included, and it outlives the mined
  rule unless you pass `--expires-at`.
- Its priority is `--priority`, else 100 or the source rule's priority + 1,
  whichever is higher. A `--priority` that does not outrank the source is
  sent with a note on stderr. Without `--priority`, a source at 10000 (the
  manual maximum) is refused before anything is written: no rule can outrank
  it.
- Its description is `--description`, else `allow, like rule <id> of flow
  <flow>`.
- Pass `--expires-at` to make the exception temporary.

To allow one user or one network instead of the whole group, write a
narrower rule. Priority 1001 is above every auto rule:

```sh
signalgate admin rules add --method signup --action allow --priority 1001 \
  --pred user_id=equal:u-1842 --description "support ticket 1842: real customer"
```

### Test a rule

`signalgate admin evaluate` runs the server's loaded rules on values you give
and stores nothing:

```sh
signalgate admin evaluate --method signup --ip 203.0.113.7 \
  --field user_agent_platform=Win32 --field hardware_concurrency=4
```

It answers the verdict and each matched rule with its action, priority and
definition. `--field` takes field-table names, typed by the table; `ip`,
`user_id` and `method` have their own flags. The engine is read as loaded:
a rule written a moment ago shows once the server has reloaded its
partition, at once through Valkey, else within 60s.

### Change, expire and remove a rule

- `signalgate admin rules rm <id>` deletes a manual rule. The delete is soft:
  explain still shows the rule for older checks.
- `PATCH /admin/v1/tenants/{tenant}/rules/{id}` changes `enabled`,
  `priority`, `action`, `expires_at` or `description`; `"expires_at": null`
  removes the expiry. The CLI has no command for it:

  ```sh
  curl -sS -X PATCH http://127.0.0.1:8081/admin/v1/tenants/default/rules/<rule id> \
    -H "Authorization: Bearer $SIGNALGATE_ADMIN_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"enabled":false}'
  ```

- **Auto rules are read-only.** A change or delete of a mined rule is `409
  RULE_AUTO_READONLY`, because the next run would overwrite it. Override one
  with a manual `allow`; remove a flow's rules by pausing or deleting the
  flow.
- `signalgate admin rules list` lists live rules, auto and manual. Filter
  with `--type auto|manual`, `--flow <name>` (the rules a flow mined),
  `--method M` and `--active true|false` (active: enabled and not expired).
  Deleted rules are not listed.

## The admin CLI

`signalgate admin` is a thin client for the admin plane. `signalgate admin
--help` prints every command with its flags.

**Flags**, before or after the command:

| Flag | Meaning |
|---|---|
| `--admin-url URL` | the admin listener; default `SIGNALGATE_ADMIN_URL`, else `http://127.0.0.1:8081` |
| `--tenant ID` | the tenant of the tenant-level commands; default `default` |
| `--output table\|json`, `-o` | `table` (default) prints a table or key-value lines; `json` prints the answer's data as it is |
| `--timeout D` | the timeout of each request; default 30s |

List commands also take `--limit N` (1 to 500), `--cursor C` and `--all`,
which follows every page; a table hints at the next page on stderr.

**Exit status:** 0 on success; 1 when the server refused the request or
could not be reached, when a flow of the step is missing
(`protect pause`, `protect resume`), or when a confirmation was refused or
could not be asked (`protect delete` without `--yes`); 2 for a usage error
or a missing or malformed admin token, in which case nothing is sent.

**Commands:**

| Command | What it does |
|---|---|
| `tenants list`, `get <id>`, `create <id>`, `set <id>`, `delete <id>` | manage tenants; `create` and `set` take `--name` and `--invalid-envelope-action dry_run_block\|block` |
| `api-keys list`, `create --name N [--expires-at T]`, `revoke <id>` | manage the tenant's API keys; `create` prints the key once |
| `collector-config` | the tenant's collector config and script tag |
| `keys` | the keyring the server has loaded, with each key's use |
| `protect --method M --target T [--prefix P] [--set KEY=VALUE]... [--replace]` | the standard setup: the light, medium and high flows of one step, in shadow mode; `--set` gives all three a step-level field |
| `protect status [<step>]` | each protected step, or one step's three flows |
| `protect live <step> [--force]` | the step's three flows block |
| `protect shadow <step>` | back to shadow mode: they record, block nothing |
| `protect pause <step>` | shadow mode, then the step's three flows stop mining |
| `protect resume <step>` | the step's paused flows mine again, in shadow mode |
| `protect delete <step> [--yes]` | delete the step's three flows and their mined rules, after a question unless `--yes`; manual rules stay |
| `flows list`, `flows get <name>` | read flows |
| `flows create <name> --method M --target T [--set K=V]... [--disabled]`, `flows create --file PATH` | create a flow |
| `flows apply (--recipe NAME \| --recipe-file PATH) --method M --target T [--prefix P] [--replace]` | create a recipe's flows |
| `flows preview <name> [--set K=V]... [--wait] [--wait-timeout D]`, `flows preview <name> --last` | request or read a preview |
| `flows enable <name>`, `flows disable <name>`, `flows delete <name>` | resume, pause or delete a flow |
| `flows action <name>... block\|dry_run_block [--force]` | go live or roll back |
| `rules list [--type] [--flow] [--method] [--active]`, `rules get <id>` | read rules |
| `rules add --method M --pred F=OP[:V]... --action A --description D [--priority N] [--expires-at T]`, `rules add --file PATH` | add a manual rule |
| `rules allow --like <id> [--priority N] [--description D] [--expires-at T]` | add an allow that outranks a rule |
| `rules rm <id>` | delete a manual rule |
| `explain <check_id>` | why a check got its verdict |
| `evaluate --method M [--user-id U] [--ip IP] [--field NAME=VALUE]...` | run the loaded rules on given values |
| `export [--out PATH]` | the tenant's settings, flows and manual rules, as JSON |
| `status` | the server's readiness, schema, sink and rule counts |
| `fields` | the field table |
| `credentials show`, `credentials forget` | the `credentials.json` that `bootstrap init` wrote; local, no request |

Notes:

- `explain` reads the check back from ClickHouse. The sink writes checks in
  batches, so a check is usually readable a few seconds after its answer.
  Until then, and for at most 60 seconds after the check, explain answers
  `404 NOT_YET_VISIBLE`; retry. The [integration guide](integration.md)
  covers explain and evaluate in full.
- `export` never includes keys, tokens, the keyring, events or mined rules.
  Rule values can be personal data, so keep an export like the database.
  `--out` creates a new file with mode 0600 and never overwrites one.
- An id argument (a rule, an API key, a check) must be a UUID, and a tenant
  argument must be a tenant id. A value of another shape is refused before
  any request, so a key pasted in the wrong place is never sent.

## Common tasks

**Protect a new step.**

```sh
signalgate admin protect --method otp.send --target otp.verified
signalgate admin protect status otp-send        # after the first runs: each flow's last run, rules, blocked fraction
signalgate admin protect live otp-send
```

**Allow a partner's network on several steps.** A manual rule holds one
method, so add one per method:

```sh
for m in signup login otp.send; do
  signalgate admin rules add --method "$m" --action allow --priority 5000 \
    --pred ip=mask:198.51.100.0/24 --description "partner integration network"
done
```

**Block a known range on a step no flow mines.**

```sh
signalgate admin rules add --method login --action block \
  --pred ip=mask:2001:db8:4::/48 --description "credential stuffing source" \
  --expires-at 2030-01-31T12:00:00Z
```

**A flow trips the guard on `base_conversion`.** Check the spelling of the
target and that target events reach `/v1/log` and are stored: an event with
a reused, expired or future-dated envelope is not. Preview a corrected
target before you change the flow:

```sh
signalgate admin flows get signup-medium                       # last_error names the condition
signalgate admin flows preview signup-medium --set target_method=signup_verified --wait
```

**A flow blocks too much.** Lower `conversion_threshold` or raise
`min_num_el_in_group`, so fewer groups qualify, and preview each change
before you apply it:

```sh
signalgate admin flows preview signup-light --set conversion_threshold=0.002 --set min_num_el_in_group=200 --wait
```

**Copy a tenant's flows to another tenant.** Each flow of an export is a
create body that names no tenant:

```sh
signalgate admin --tenant staging export --out staging.json
jq -c '.flows[]' staging.json | while read -r f; do
  printf '%s' "$f" | signalgate admin --tenant default flows create --file -
done
```

With the compose stack, `--out` writes inside the container, so the file
never reaches the host. Redirect the export instead, in a subshell with
`umask 077` so the new file is 0600 as with `--out`, and give `-T` to
each run whose input or output is a file or a pipe:

```sh
(umask 077 && docker compose run --rm -T cli --tenant staging export > staging.json)
jq -c '.flows[]' staging.json | while read -r f; do
  printf '%s' "$f" | docker compose run --rm -T cli --tenant default flows create --file -
done
```

Where `--out` refuses an existing file, the redirect replaces an existing
`staging.json` and keeps that file's mode, so remove an old export first.

The export keeps each flow's `enabled` and `action`, so a flow that was live
is created live.

**Stop all blocking by one flow right now.**

```sh
signalgate admin flows action signup-light dry_run_block
```

Or by the whole step: `signalgate admin protect shadow <step>`.
