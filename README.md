# Monitorozo

Monitorozo is a small, self-hosted Linux monitoring system written in Go. This
repository contains a production-oriented monitoring stack: a lightweight agent,
authenticated ingestion server, SQLite persistence, secure dashboard and a CPU
threshold SMTP alert. It also includes authenticated live updates, CPU/RAM
history charts, seven-day raw retention, 90-day hourly aggregates, disk I/O
rates and per-interface network throughput. Its alert engine supports
pending/firing/resolved CPU, memory, disk and offline rules, cooldown,
delivery retry, recovery mail, acknowledgement and history.
Optional checks cover selected systemd units, Docker containers and health,
HTTP/HTTPS status and latency, TLS certificate lifetime, and TCP reachability.
A per-server "Biztonság" section shows pending package and security updates
and reboot state (`apt-check`, opt-in) plus container image CVE counts from a
daily, root-run Trivy scan (`monitorozo-cvescan.timer`, summarized by
`monitorozo-agent trivy-summary`), with grace-period alerts for pending
security updates/reboots, fixable critical CVEs and stale scans.
Reports are first committed to a bounded on-disk spool, so short outages and
agent restarts do not discard pending telemetry.

The exact scope and production-cut non-goals are in
[IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md). Do not expose development
HTTP to an untrusted network.

## Repository layout

```text
cmd/agent              agent executable
cmd/server             server executable and credential utilities
internal/agent         delivery queue, sequence state and retry
internal/collector     /proc and statfs Linux collectors
internal/checks        optional systemd, Docker, HTTP/TLS, TCP and package/CVE checks
internal/trivy         Trivy JSON summarizer behind "monitorozo-agent trivy-summary"
internal/server        HTTP API, dashboard and security middleware
internal/storage       SQLite migrations and queries
internal/alerts        alert rule engine and lifecycle evaluation
internal/email         STARTTLS SMTP delivery
internal/auth          token hashing, sessions and rate limiting
internal/config        strict YAML plus environment overrides
web                    embedded HTML/CSS/vanilla JavaScript
deploy/systemd         hardened native units
deploy/docker          Dockerfiles and Compose
migrations             ordered embedded SQL migrations
docs                   threat model and operations runbook
scripts                install, update, rollback, backup, restore, uninstall and CVE scan helpers
```

## Build and test

Go 1.27.1 or a newer patched Go release is required.

```bash
go mod download
make lint
make test
make release VERSION=0.1.0
```

Release binaries are statically linked for Linux amd64 and arm64. Version,
commit and build time are injected with linker flags and available through
`monitorozo-agent -version` and `monitorozo-server -version`. CI verifies
modules, formatting, shell scripts, Compose, `go vet`, race-enabled tests and
both release architectures. It runs the official Go vulnerability scanner,
boots the Linux agent, enforces the 30 MiB steady-state RSS target and verifies
graceful SIGTERM shutdown. Pushing a `v*` tag publishes checksummed GitHub
release assets.

## Development quick start

Generate strong credentials without placing the plaintext token in Git:

```bash
openssl rand -hex 32
go run ./cmd/server hash-token 'PASTE_RANDOM_TOKEN'
go run ./cmd/server hash-password 'A-unique-long-admin-password'
go run ./cmd/server generate-secret
```

Copy the example configuration to local files, set
`insecure_dev_http: true`, `secure_cookies: false`, use a temporary database
path, and insert the generated hashes. Start the server and then the agent:

```bash
go run ./cmd/server -config server.local.yaml
go run ./cmd/agent -config agent.local.yaml
```

Open `http://127.0.0.1:8080/`. The dashboard remains empty until a real agent
report arrives.

## Configuration precedence

YAML is read first; supported `MONITOROZO_*` environment variables override
it. Secret overrides include:

- `MONITOROZO_AGENT_TOKEN`
- `MONITOROZO_ADMIN_PASSWORD_HASH`
- `MONITOROZO_SESSION_SECRET`
- `MONITOROZO_SMTP_PASSWORD`
- `MONITOROZO_APP_HEALTH_TOKEN` (or the variable named by `app_health[].token_env`)

Never commit populated environment files. Protect them with mode `0640` and a
service-specific group.

## Production deployment

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for exact Ubuntu, AWS, Nginx,
Let's Encrypt, SMTP/SES, systemd, logging, backup, restore, update, rollback and
uninstall procedures.

The central server can run natively or through the hardened Compose service.
The optional Compose `agent` profile reads host telemetry through explicit
read-only `/proc`, `/sys` and root mounts; native systemd remains the preferred
least-privilege production agent deployment.

### Updates through the licence issuer (`monitorozo-frissito`)

Production hosts are updated only through the licence issuer
(https://licenc.acuwall.hu → **Monitorozó**), the same way the AcuSoft
instances are, and no source tree is kept on them. Every release publishes,
next to the binaries, `monitorozo-frissito` (the host-side updater) and
`monitorozo-update.sh` (a copy of `scripts/update.sh`), all listed in
`SHA256SUMS`.

1. Release: add a `CHANGELOG.md` section, then `git tag vX.Y.Z && git push
   origin vX.Y.Z`. The release workflow builds and publishes the GitHub
   release. The issuer fetches it hourly, or straight away with **Kiadások
   lekérése**, and stores the SHA-256 of every file.
2. One-time setup per host (already-installed binaries are detected):

   ```sh
   curl -fsSLo /tmp/monitorozo-frissito https://github.com/broist/check_agent/releases/download/vX.Y.Z/monitorozo-frissito
   sha256sum /tmp/monitorozo-frissito   # compare with SHA256SUMS of the release
   sudo bash /tmp/monitorozo-frissito install --issuer https://licenc.acuwall.hu
   ```

   This generates a host id and secret (`/etc/monitorozo/frissito.env`, mode
   0600), installs `/usr/local/sbin/monitorozo-frissito` and the
   `monitorozo-frissito.timer` (every 5 minutes). It then checks in. The host
   appears on the issuer as *jóváhagyásra vár* (awaiting approval); approve it
   there.
3. Updating: on the Monitorozó page pick the target version, with an optional
   time window. Within 5 minutes the host:
   - downloads the binaries for its components from the GitHub release;
   - verifies them against the hashes from the issuer;
   - runs the release's `update.sh`, which makes a backup, swaps the binaries,
     checks readiness and rolls back on failure;
   - replaces itself with the new updater and prunes old release backups,
     keeping the last two;
   - deletes the downloaded files and reports the result.

   A failed target is retried after 60 minutes.

`sudo monitorozo-frissito status` shows the host id, versions, the last plan and
the last result.

## AWS Lightsail inventory

The detail panel can show each machine's Lightsail instance: plan (bundle),
price, vCPU/RAM/disk, blueprint, zone, static/private IP, firewall rules,
snapshots and the current month's data transfer against the plan allowance.
It is read hourly with read-only API calls and kept in memory only.

1. Create an IAM policy (read-only, one region):

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": [
         "lightsail:GetInstances", "lightsail:GetInstance", "lightsail:GetBundles",
         "lightsail:GetBlueprints", "lightsail:GetStaticIps",
         "lightsail:GetInstancePortStates", "lightsail:GetInstanceSnapshots",
         "lightsail:GetAutoSnapshots",
         "lightsail:GetInstanceMetricData"
       ],
       "Resource": "*",
       "Condition": {"StringEquals": {"aws:RequestedRegion": "eu-north-1"}}
     }]
   }
   ```

2. Create an IAM user without console access, attach the policy, and create
   an access key for "Application running outside AWS".
3. Add `AWS_ACCESS_KEY_ID=` and `AWS_SECRET_ACCESS_KEY=` lines to
   `/etc/monitorozo/server.env` (root:monitorozo-server, 0640) and restart
   `monitorozo-server`. Keys are never read from YAML.

Agents are matched to instances by the private IP in the default Lightsail
hostname (`ip-172-26-0-127`), then by instance name = hostname, then by the
public IP their reports arrive from; `lightsail.instances` in `server.yaml`
overrides this per agent.

## AWS costs page (`/koltsegek`)

The "Költségek" page shows the whole AWS account's monthly cost per service
(Cost Explorer, unblended cost) for the last 12 months plus the current month
to date and the AWS forecast, in USD and HUF. Services are taken from the
data, so a new service shows up by itself and a cancelled one drops to zero
from the next month. Credits, refunds and tax are separate rows; each service
can be expanded to its usage types (bundle, snapshot storage, transfer, ...).

HUF uses the official MNB rate: the rate valid on the month's last day for
closed months (the invoice's performance date) and the latest rate for the
current month. Rates are stored, so past months do not change later.

Every Cost Explorer request costs 0.01 USD. A refresh makes three (costs,
usage types, forecast), every `costs.refresh_interval` if set (e.g. 12h is ~1.8
USD/month); the schedule is stored in the database so restarts and deploys
do not cause extra requests. The default `refresh_interval: 0` makes no
background requests at all: data is only fetched with the page's button
(and the budget check runs only then). "Frissítés most" is limited to once per 15
minutes. With `costs.monthly_budget_usd` set, one email is sent per month when
the forecast reaches the budget (warning) and one when the spend does
(critical), to the dashboard's notification recipient.

The same IAM user needs a **second statement** without the region condition
(Cost Explorer is a global service signed for us-east-1):

```json
{
  "Effect": "Allow",
  "Action": ["ce:GetCostAndUsage", "ce:GetCostForecast"],
  "Resource": "*"
}
```

Cost Explorer must have been opened once in the console (Billing → Cost
Explorer); after the first enablement it takes about 24 hours to have data.

## Off-site backups (S3)

With the same AWS keys the server lists every bucket named
`backups.bucket_prefix*` (default `acusoft-mentes-`) once an hour
(`backups.refresh_interval`): size per storage class, the backup series
(`<kind>/YYYY/MM/DD/<backup_id>/…`, kind `peldany` or `licenckiado`) and the
newest complete backup (a set is complete once its `manifest.json` is
uploaded — the backup script uploads it last). The newest manifest of each
series names the machine (`host`); the series of a machine that has an agent
appears in its detail panel, and when its newest complete backup is older
than `backups.max_age` (default 30h) the **critical** `backup_stale` alert
fires on that machine. Every bucket, watched or not, is listed on the costs
page. `backups.agents` can map a bucket (or `bucket/kind`) to an agent
explicitly. A failed S3 listing changes no alert. Requests: one ListBuckets
plus one ListObjectsV2 page per 1000 objects per bucket and refresh, and one
GetObject per new backup — a fraction of a cent a month.

Add a **third statement** to the IAM user (S3 is not limited by the
Lightsail statement's region condition; the buckets may be in any region):

```json
{
  "Sid": "MonitorozoBackupInventory",
  "Effect": "Allow",
  "Action": ["s3:ListAllMyBuckets"],
  "Resource": "*"
},
{
  "Sid": "MonitorozoBackupBuckets",
  "Effect": "Allow",
  "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
  "Resource": "arn:aws:s3:::acusoft-mentes-*"
},
{
  "Sid": "MonitorozoBackupManifests",
  "Effect": "Allow",
  "Action": ["s3:GetObject"],
  "Resource": "arn:aws:s3:::acusoft-mentes-*/*/manifest.json"
}
```

The manifest holds only the backup metadata (no key material in clear; the
backup parts themselves are age-encrypted and never read). Without the
GetObject statement everything works except the automatic machine match —
use `backups.agents` then.

## Application health (AcuSoft)

The agent can poll token-protected application health endpoints (AcuSoft
`GET /api/monitor/health`, `Authorization: Bearer <token>`). Configure them in
`agent.yaml` under `app_health` (see `config/agent.example.yaml`); the token
comes only from the environment variable named by `token_env` (default
`MONITOROZO_APP_HEALTH_TOKEN`, e.g. in `/etc/monitorozo/agent.env`), never
from YAML, the database, logs or alert text.

```yaml
app_health:
  - name: acusoft
    url: https://cloud.example.com/api/monitor/health
    token_env: MONITOROZO_APP_HEALTH_TOKEN
    interval: 60s
    timeout: 10s
```

Each endpoint is polled on its own `interval` (15s–1h, default 60s) in the
background and once before the first report; reports carry the latest
result. Requests use TLS verification, a timeout, a 256 KiB response limit
and follow redirects only to the same host (never HTTPS→HTTP). The response
must be one JSON object with `app`, `status` and `checks[]` (`key` matching
`[a-z0-9_]{1,40}`, `status` `ok|warning|critical`, `message`; `label`,
`age_seconds`, `version`, `instance`, `generated_at` optional); unknown
fields are ignored, anything else invalid is an endpoint failure.

Server-side alerts (evaluated once per poll, by its `checked_at`):

- `app_health` per agent and check key (resource `<name>/<key>`), severity
  `warning`/`critical` from the check status, after
  `app_health_failure_count` (default 2) consecutive non-ok polls; recovery
  at the first ok poll. The key set is open-ended; a key that disappears
  from a successful response resolves its alert.
- `app_health_unreachable` per endpoint (critical, same debounce): network
  error, HTTP 401/403 (bad token), 404 (no token configured in the app),
  other non-200 status, non-JSON or invalid response. While it is open the
  per-check alerts keep their state.

The latest result (checks with status colour and message, app version,
report time) is shown in the machine's detail panel. Upgrade the server
before the agents: an older server rejects reports with `app_health`.

## Telegram alerts

Besides email, alerts can be sent to Telegram (Értesítések page →
Telegram-értesítések): enabled toggle, bot token (from @BotFather), chat ID,
and the same warning/recovery switches as email (critical alerts always go).
The bot token is stored AES-GCM sealed with a key derived from
`session_secret` (purpose `telegram-bot-token`), never shown again and never
logged; changing `session_secret` requires entering it again. "Chat ID
keresése" calls `getUpdates` and lists the chats that recently wrote to the
bot (it fails while the bot has a webhook); "Próbaüzenet küldése" sends a
test message without saving. Messages are plain text (severity emoji,
machine, rule, Europe/Budapest time, dashboard link), sent by a background
worker with up to three attempts and backoff, honouring `429 retry_after`.
A Telegram failure never blocks email or the alert engine; errors are
logged with the token redacted. The server needs outbound HTTPS to
`api.telegram.org`.

## Security

The server stores only Argon2id agent-token hashes. Admin passwords use bcrypt.
Ingestion has body limits, strict validation, IP rate limiting and transactional
timestamp/sequence replay protection. The dashboard uses opaque server-side
sessions, Secure/HttpOnly/SameSite cookies, CSRF checks and a restrictive CSP.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before exposing the service.
