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

## Security

The server stores only Argon2id agent-token hashes. Admin passwords use bcrypt.
Ingestion has body limits, strict validation, IP rate limiting and transactional
timestamp/sequence replay protection. The dashboard uses opaque server-side
sessions, Secure/HttpOnly/SameSite cookies, CSRF checks and a restrictive CSP.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before exposing the service.
