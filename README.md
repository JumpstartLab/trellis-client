# Trellis client

The gem half of Trellis: the conventions that run inside an app. The fleet's
rules and the auditor that checks apps against them live in a separate private
repo; this one stays public so apps can install it without a GitHub token.

Shared conventions for Jumpstart Lab's Rails apps, so they can be decided once
instead of copied into each one.

Version 0.2 holds error reporting, heartbeats and deep health checks. All three
are inert without configuration.

## Install

```ruby
gem "trellis", github: "JumpstartLab/trellis-client"
```

Rails apps need nothing else — a railtie installs error reporting at boot.

## Error reporting

Set `SENTRY_DSN` and reporting turns on. Leave it unset — locally, in tests — and
nothing happens, with no conditional in the app.

The setup is short, but it fixes five decisions in one place:

- **No PII.** In sentry-ruby, `send_default_pii` gates request bodies, headers
  and user identity together, and it stays false. Apps here handle documents,
  transcripts, and personal notes; a report should say that something broke, not
  carry a copy of what was being handled at the time.
- **Errors, not APM.** Traces are off. They carry request data we have chosen not
  to send, and latency is not the problem being solved.
- **404s and CSRF failures are not defects.** Reporting client behaviour trains
  people to ignore reports.
- **Silent without a DSN**, so adoption never requires touching app code twice.
- **A way to prove it works.** `SENTRY_SELFTEST=1` sends one message at boot.
  Set it, deploy, find the event, unset it — otherwise instrumentation only
  proves itself once something is already broken.

Optional: `SENTRY_ENVIRONMENT`, `SENTRY_RELEASE`.

For app-specific additions, set `TRELLIS_SKIP_AUTOINSTALL=1` and call it directly:

```ruby
Trellis.install_observability! do |config|
  config.excluded_exceptions += ["MyApp::ExpectedThing"]
end
```

Note for anyone porting settings from a Python service: `max_request_body_size`
does not exist in sentry-ruby and raises `NoMethodError` at boot.
`send_default_pii = false` covers the same ground.

## Heartbeats

```ruby
Trellis.checkin(:nightly_backup)   # reads TRELLIS_CHECKIN_NIGHTLY_BACKUP
```

Call it at the **end** of the work. A checkin at the start reports that the job
began, which was never in doubt.

Error tracking only sees jobs that run and raise. It cannot see a job that
stopped running, or one that runs and quietly does nothing — so here the job
reports that it finished, and silence is what raises the alarm. No configured
URL means no-op, so the call can be added before the monitor exists.

The ping is a POST with no body, which GlitchTip heartbeats require and Uptime
Kuma push monitors accept. Any answer but a 2xx is logged with its status and
the env var's name, never the URL.

## Schedules

For an app with no job scheduler, `Trellis.schedule` replaces the hand-rolled
"wake every minute and check the time" thread:

```ruby
# config/initializers/schedules.rb
Trellis.schedule(:weekly_report, at: "wed 13:00", zone: "America/Denver") { WeeklyReport.publish }
Trellis.schedule(:warm_cache, at: "weekdays 6:30, daily 12:30", zone: "America/Denver") { CacheWarmer.call }
Trellis.schedule(:poll_inbox, every: 300) { Inbox.poll }
```

`at:` takes `<day|daily|weekdays> HH:MM`, comma-separated, in `zone:` (default
UTC). `every:` takes seconds, counted from boot; pass `run_at_start: true` to
run once at boot as well.

What it does that the hand-rolled threads didn't:

- An error goes to Sentry, tagged `trellis_schedule`, not only to the log.
- A run that finishes calls `Trellis.checkin(name)`, so set
  `TRELLIS_CHECKIN_<NAME>` to a heartbeat monitor and a schedule that stops,
  for any reason, ends in an alert. A failed run doesn't check in.
- Each run gets its own thread, so a slow task doesn't delay the others, and a
  run still going when its next slot arrives skips that slot.
- Inside Rails, each run is wrapped in the app's executor, as a job would be.

Nothing is persisted: a restart across a firing time misses that run, and the
heartbeat is what tells you. If a run must never be missed or repeated, keep a
guard inside the block (a row per run, say). The clock runs in the process
that calls `schedule`, so call it from one process only.

Apps on Solid Queue already have a scheduler in `config/recurring.yml`; add
`Trellis.checkin` at the end of those jobs instead.

## Deep Health

`/up` says the app booted. `/up/deep` says whether each third-party credential
the app depends on still works, and names the first one that doesn't.

Register one cheap, read-only check per credential in an initializer. A check
passes by returning truthy and fails by returning false or raising. It must
send nothing: no messages, no posts, no mail.

```ruby
# config/initializers/deep_health.rb
Trellis::DeepHealth.register(:lightdash) do
  Trellis::DeepHealth.get("#{ENV.fetch('LIGHTDASH_URL')}/api/v1/org",
                          headers: { "Authorization" => "ApiKey #{ENV.fetch('LIGHTDASH_API_KEY')}" })
end

# config/routes.rb
mount Trellis::DeepHealth.endpoint => "/up/deep"
```

`Trellis::DeepHealth.get` raises `TokenRejected` on 401 or 403, `Unavailable`
on 429 or 5xx, and `Failure` on any other non-2xx. A check that inspects a body
(Slack's `auth.test` answers 200 with `"ok": false`) raises one of those itself.

The answer is 200 when every check passes and 503 otherwise:

```json
{"ok":false,"checked_at":"2026-12-07T18:00:00Z","cause":"lightdash",
 "checks":{"lightdash":{"ok":false,"class":"token_rejected"},"slack":{"ok":true}}}
```

- **Open, so an allow-list.** Per check, only `ok` and one of four fixed
  classes: `token_rejected`, `unavailable`, `timeout`, `error`. Classes come
  from exception classes, never messages, so no upstream text or credential
  reaches the response or the log. There is no operator view.
- **Cheap to poll.** A passing result is reused for 60 seconds and a failing
  one for 120, so traffic during an outage does not call the vendor on every
  request. Callers that arrive mid-run get the last report instead of waiting.
- **Bounded.** The checks run in parallel under a 10-second deadline. A check
  past it is stopped and reported as `timeout`.
- **Opt in.** Nothing is mounted until the app mounts it.

Tune with `Trellis::DeepHealth.configure(deadline: 10, ttl: 60, failure_ttl: 120)`.
If the app sets `config.hosts`, the prober's host must be allowed for `/up/deep`
as it is for `/up`.

## Zitadel tokens

Whether a bearer token is a genuine Zitadel access token meant for this app.
Replaces the nine hand-copied `Zitadel::TokenVerifier`s (identity#53), keeping
the strictest rules any of them had.

```ruby
# config/initializers/zitadel.rb
ZITADEL = Trellis::Zitadel::TokenVerifier.new(
  issuer: ENV.fetch("ZITADEL_ISSUER", "https://identity.jumpstartlab.com"),
  audience: ENV.fetch("ZITADEL_PROJECT_ID") # or a list
  # client_id: "..."  # only to pin one client (azp)
)

# in a controller
claims = ZITADEL.verify!(bearer)   # Invalid -> 401, Unavailable -> 503 + Retry-After
email  = Trellis::Zitadel::Claims.verified_email(claims)
actor  = Trellis::Zitadel::Claims.actor(claims)   # nil for a direct sign-in
```

- **Checks:** RS256, `iss`, `aud` (any of a list), `exp` and `nbf` with 30 s of
  leeway, `exp`/`iat`/`sub` required, `iat` not in the future, no ID tokens
  (`nonce`/`at_hash`), and `azp` when a client is pinned. `verify` returns nil
  instead of raising `Invalid`; `Unavailable` always raises.
- **Keys:** one cache per process and issuer. Fresh for 5 minutes, refreshed by
  one thread while the rest keep serving; a failed refresh keeps the old set.
  An unknown `kid` refetches at most every 5 s (a forged kid can't force a
  fetch per request), and a `kid` Zitadel minted in the last minute waits up
  to 5 s for its key to be published.
- **Sign-in:** an app running its own login checks the ID token with
  `Trellis::Zitadel::IdTokenVerifier.new(issuer:, client_id:).verify!(id_token, nonce:)`:
  same keys and signature checks, `aud` is the client id, and the nonce must
  match the one the sign-in started with.
- **Not here:** who may do what. Grants, roles, trusted actors and anything
  keyed on an email stay in the app, using `Claims` to read the token.
- **Service tokens** (client credentials an app caches for itself): cache them
  for at most an hour, and on a 401 drop the cached one and retry once. The
  2026-12-08 Zitadel v4 cutover retired the signing keys and every 12-hour
  cached token failed until purged by hand (switchboard#348, momentum#427).

### Python and JavaScript

The same verifiers, rules and key handling for the apps that aren't Ruby, in
this repo so a change to the rules lands in all three languages at once.
Install pinned to a commit (no git needed in the build image):

```text
# requirements.txt
trellis-zitadel @ https://github.com/JumpstartLab/trellis-client/archive/<sha>.tar.gz#subdirectory=python
```

```python
from trellis_zitadel import TokenVerifier, IdTokenVerifier, Invalid, Unavailable, claims

ZITADEL = TokenVerifier(issuer=ISSUER, audience=os.environ["ZITADEL_PROJECT_ID"])
token_claims = ZITADEL.verify(bearer)          # sync; blocks on a key fetch
token_claims = await ZITADEL.averify(bearer)   # async; never blocks the loop
# Invalid -> 401; Unavailable -> 503 with Retry-After: Unavailable.retry_after
claims.verified_email(token_claims)
```

```json
"dependencies": {
  "@jumpstartlab/trellis-zitadel": "https://codeload.github.com/JumpstartLab/trellis-client/tar.gz/<sha>",
  "jose": "^6"
}
```

```js
import { TokenVerifier, Invalid, Unavailable, Claims } from "@jumpstartlab/trellis-zitadel";

const ZITADEL = new TokenVerifier({ issuer: ISSUER, audience: process.env.ZITADEL_PROJECT_ID });
const claims = await ZITADEL.verify(bearer);   // error.status is 401 or 503; Unavailable has retryAfter
```

Python's `verify_or_none` and JavaScript's `verifyOrNull` are Ruby's `verify`.
Types for TypeScript ship in `js/index.d.ts`.

## Scope

In: conventions we want every app to share, and to change in one place.

Out: deployment config, authorization policy, and anything that would make
upgrading this gem a prerequisite for shipping an app.

## Development

```bash
bundle install
bundle exec rake test
```
