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

## Scope

In: conventions we want every app to share, and to change in one place.

Out: deployment config, authorization policy, and anything that would make
upgrading this gem a prerequisite for shipping an app.

## Development

```bash
bundle install
bundle exec rake test
```
