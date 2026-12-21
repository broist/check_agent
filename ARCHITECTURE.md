# Monitorozo architecture

## Scope

This milestone implements the first production-oriented vertical slice:

1. a Linux agent reads CPU, memory, filesystem and uptime metrics from `/proc`
   and `statfs(2)`;
2. the agent sends signed-in requests to the server over HTTP(S);
3. the server validates, rate-limits and persists reports in SQLite;
4. an authenticated dashboard shows the latest real report;
5. a configurable CPU threshold can create an alert and send SMTP mail;
6. both binaries can run as hardened systemd services.

The MVP gate has been passed. Aggregation, SSE, alert acknowledgement and
optional systemd, Docker, HTTP/TCP/TLS checks are now implemented. Token
self-service remains an operator configuration workflow.

## Components

```text
/proc, statfs
     |
     v
monitorozo-agent -- bounded memory queue -- HTTPS POST /api/v1/reports
                                         |
                                  bearer token (hashed at rest)
                                         |
                                         v
                              monitorozo-server
                              | validation/rate limit
                              | replay protection
                              | alert evaluator -> SMTP
                              v
                         SQLite (WAL mode)
                              |
                     authenticated dashboard
```

### Agent

`cmd/agent` wires configuration, structured JSON logging, signal handling,
collection and delivery. `internal/collector` reads Linux kernel interfaces
without invoking shell commands. CPU utilization is computed from two
successive `/proc/stat` samples. Disk I/O and interface traffic rates are
calculated from successive `/proc/diskstats` and `/proc/net/dev` counters,
including safe handling of counter resets. Filesystems are discovered through
`/proc/self/mountinfo`, filtered to real filesystems, and measured with
`unix.Statfs`.

`internal/checks` runs configured probes concurrently with per-check deadlines.
It invokes `systemctl show` directly (without a shell) only for explicitly
listed units, queries the read-only Docker HTTP API over its Unix socket,
performs bounded HTTP(S) requests with TLS verification, and uses timed TCP
dials. URL userinfo is rejected and query strings are removed from telemetry
and error messages. A missing Docker socket is reported as an unavailable
integration rather than failing base metric collection.

Application health endpoints (`app_health`, e.g. AcuSoft `/api/monitor/health`)
are polled by a background poller on their own interval with a bearer token
read from the environment, TLS verification, a 256 KiB body limit, same-host
redirects only and strict response validation; reports carry the latest
cached result with its `checked_at`.

Reports are atomically committed as mode-0600 JSON files to a fixed-capacity
on-disk FIFO before delivery. Files and the containing directory are synced on
Linux; successful or permanently invalid reports are removed only after a
server response. The sender drains files in sequence order with capped
exponential backoff and jitter. When the spool is full, the oldest report is
discarded and a structured warning is logged without secrets. Incomplete
temporary files are cleaned at startup. Sequence numbers are persisted
atomically so a restart does not make valid traffic look like a replay.

### Server

`cmd/server` wires configuration, SQLite storage, authentication, alerting and
HTTP routing. The ingestion endpoint accepts a bounded JSON body, authenticates
an agent token against an Argon2id-derived hash, checks timestamp skew and a
strictly increasing sequence number in the same transaction as insertion, then
evaluates the report.

Buffered measurements may be accepted up to `max_report_age` (24 hours by
default), while future timestamps remain limited by `max_clock_skew`.
Transactional sequence checks remain authoritative replay protection. Stale
backfill is stored for history but does not evaluate current-state rules;
receiving it still resolves an agent-offline alert because the connection is
active.

SQLite uses WAL, foreign keys, a busy timeout, prepared statements through
`database/sql`, one writer connection and indexed time-series tables.
Migrations are embedded in the binary and applied transactionally.

Raw reports are retained for seven days by default. A bounded maintenance job
upserts completed hours into an hourly CPU/RAM aggregate table and retains
those points for 90 days. Both periods and the maintenance interval are
configurable. History responses are capped and downsampled in-process.

The dashboard uses embedded Go templates, CSS and vanilla JavaScript. It does
not display synthetic data. Canvas charts query authenticated raw/hourly
history, and an authenticated Server-Sent Events stream signals new reports.
Authentication uses bcrypt, opaque server-side
sessions, Secure/HttpOnly/SameSite cookies, CSRF tokens, idle/absolute expiry
and per-IP login throttling. Security headers are applied globally.

### Alert flow

The rule engine evaluates CPU and memory duration thresholds, per-mount disk
warning/critical thresholds, agent-offline state, selected systemd services,
Docker state/health, three consecutive HTTP failures, and TLS lifetime.
Application health check entries (`app_health`) and endpoint failures
(`app_health_unreachable`) are evaluated once per agent poll (deduplicated by
`checked_at`) and fire after `app_health_failure_count` consecutive non-ok
polls. Rules move through
`pending`, `firing` and `resolved`; every transition is audited. Notifications
are stored before delivery, retried by one bounded background worker and
deduplicated with a configurable cooldown. Firing and recovery e-mails contain
the resource, measured value, threshold, start time and outage duration.
Operators can acknowledge active alerts through a CSRF-protected dashboard
action. SMTP can be disabled for local development. Telegram is an optional
second channel: a background worker sends the same transitions (bot token
sealed at rest with a `session_secret`-derived AES-GCM key); its failures never block email delivery or alert evaluation.

## Configuration and secrets

Each binary reads YAML followed by `MONITOROZO_*` environment overrides.
Secrets may be provided only by environment in production. Example values are
deliberately invalid. Configuration files containing secrets must be owned by
root and mode `0600`; service users only receive values through systemd
credentials or a protected EnvironmentFile.

Agent tokens are never stored plaintext by the server. An operator generates
an Argon2id encoded token hash with `monitorozo-server hash-token`. Admin
passwords use `monitorozo-server hash-password`.

## Security boundaries

- Internet clients terminate TLS at Nginx.
- The server listens on loopback by default.
- Only `/healthz`, `/readyz`, `/login` and the ingestion endpoint are
  unauthenticated.
- The agent service has no write access outside its state directory.
- The server service can write only its state directory.
- Docker checks are disabled by default. Enabling them requires Unix-socket
  access, which is effectively root-equivalent on a standard Docker daemon.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for abuse cases and controls.

## Availability and recovery

The agent keeps a bounded durable spool during network outages and across
restarts. The server
returns explicit status codes so permanent errors are not retried forever.
SQLite backup uses its online backup command while WAL is enabled. Service
deployment keeps the previous binary to permit rollback.

CI runs formatting, module verification, `go vet`, ShellCheck, Compose
validation, the Go race detector and cross-architecture release builds.
Immutable action commits are used. Tagged builds publish four static binaries
and SHA-256 checksums. CI also measures the live Linux agent RSS against the
30 MiB target and verifies graceful SIGTERM shutdown. Native updates take an
online SQLite backup when updating the server, stop only the selected
component, apply its binary, verify health and automatically restore the
previous binary/database if startup fails.

## Resource targets

- Agent steady-state RSS target: below 30 MiB.
- Base metrics use no subprocesses; optional systemd checks execute bounded
  `systemctl show` subprocesses for configured units.
- Default collection period: 10 seconds (hard minimum: 5 seconds).
- Bounded report body: 256 KiB.
- Bounded disk spool, request deadlines and capped database connections.
