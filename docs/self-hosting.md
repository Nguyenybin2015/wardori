# Self-hosting

The Wardori server is a dashboard, an API and a background scanner in one container, with PostgreSQL beside it.
It keeps the findings of all projects, rescans repositories every day, and gives each team access to its own
projects. Nothing is sent to us: there is no account, no licence key and no telemetry.

## Requirements

- Linux with Docker Engine and the Compose plugin (`docker compose version`), git and OpenSSL; the prebuilt
  image covers linux/amd64 and linux/arm64
- 10 GB of free disk space: about 1 GB for the image, 2 GB for vulnerability data, the rest for your findings and
  cloned repositories
- 4 GB of memory is a good start. The server needs little when idle; scans of large repositories need the most.
- Outgoing https to GitHub, container registries, osv.dev, first.org and cisa.gov
- For a team: a host name and a reverse proxy with TLS

## Quick start

Get the source:

```bash
git clone https://github.com/Nguyenybin2015/wardori
cd wardori
```

Create the settings, with random secrets. Run this block **once**:

```bash
cp .env.example .env
chmod 600 .env
sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|; s|^WARDORI_SECRET_KEY=.*|WARDORI_SECRET_KEY=$(openssl rand -base64 32)|" .env && rm .env.bak
```

Pull the prebuilt image and start. Nothing is built on your machine:

```bash
docker compose up -d --wait
```

The image is `ghcr.io/nguyenybin2015/wardori`, published for `linux/amd64` and `linux/arm64` and signed with
Cosign plus SLSA build provenance. You can pull a pinned release directly:

```bash
docker pull ghcr.io/nguyenybin2015/wardori:v0.5.0
```

By default Compose uses the `latest` tag; to pin a release, set `WARDORI_VERSION` in `.env`, for example
`WARDORI_VERSION=v0.5.0`, and run `docker compose up -d --wait` again. For immutable digest pinning in
production, pin by `@sha256:<digest>` from the GitHub Packages page or
`docker buildx imagetools inspect ghcr.io/nguyenybin2015/wardori:v0.5.0` (do not pull `:sha256-...` tags,
which are Cosign signature and attestation artifacts rather than runnable images). See
[verify a download](install.md#verify-a-download) to verify who built the image before running it.

To build the image from this source tree instead, copy the example override file and build:

```bash
cp docker-compose.override.yml.example docker-compose.override.yml
docker compose up --build -d --wait
```

Delete `docker-compose.override.yml` to go back to the prebuilt image.

Create the first administrator (12 characters or more; the password is visible while you type):

```bash
docker compose exec wardori wardori user create you@example.com --org default
```

Open <http://localhost:8686> and sign in.

Keep a copy of `.env` in a safe place. The database password is set at the first start only, and the secret key
decrypts the single sign-on secret and the tokens for tickets.

## Add projects

**From the dashboard.** Choose **Projects > Add a project** and paste the `https://...` address of a repository. The
server clones it, scans it, and scans it again every day, so that new CVEs show up in code that did not change.

For private repositories, put a read-only token into `.env` and run `docker compose up -d`. The person who adds the
project needs the organisation-wide member role:

```bash
WARDORI_GIT_TOKEN=your_read_only_token
WARDORI_GIT_TOKEN_HOST=github.com
```

**From your machine or CI.** Create a key under **Settings > API tokens**, or for a single project on its page, then:

```bash
export WARDORI_URL=http://localhost:8686
export WARDORI_TOKEN=wdr_paste_your_key
wardori scan . --push
```

A key for one project can only send results to that project and environment. It is shown once. For pipelines see
[running Wardori in CI](ci.md).

**On every push to GitHub.** Set `WARDORI_GITHUB_WEBHOOK_SECRET` in `.env` to a random value, run
`docker compose up -d`, and add a webhook to the repository: address `https://wardori.example.com/api/webhooks/github`,
content type `application/json`, the same secret, only the push event.

## Domain and TLS

Port 8686 listens on the machine itself only. Do not open it to the network; put a reverse proxy with TLS in front.

With Caddy, which gets the certificate by itself (`/etc/caddy/Caddyfile`):

```
wardori.example.com {
    reverse_proxy 127.0.0.1:8686
}
```

With nginx, inside a `server` block that already has your certificate:

```nginx
location / {
    proxy_pass http://127.0.0.1:8686;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 300s;
    client_max_body_size 64m;   # reports of large projects; nginx allows 1 MB by default
}
```

Then tell Wardori its address, and which proxy to believe, so that login limits see the real visitors. This prints
the address of the proxy as the container sees it:

```bash
docker network inspect wardori_default -f '{{(index .IPAM.Config 0).Gateway}}/32'
```

```bash
WARDORI_PUBLIC_URL=https://wardori.example.com
WARDORI_TRUSTED_PROXIES=172.18.0.1/32
```

Put both into `.env`, with your own values, and run `docker compose up -d`. An https address also turns on Secure
cookies. Next: [single sign-on and access by project](sign-in.md).

## Backup

Two things matter: the database and `.env`. The `cache` volume only holds downloads.

```bash
bash -euo pipefail -c 'umask 077; f="wardori-$(date +%F)"; docker compose exec -T db pg_dump -U wardori --clean --if-exists wardori | gzip > "$f.sql.gz.tmp" && gzip -t "$f.sql.gz.tmp" && mv -f "$f.sql.gz.tmp" "$f.sql.gz" && install -m 600 .env "$f.env"'
```

The copy of `.env` holds secrets: store it encrypted. A cron entry for a daily backup at 03:15:

```
15 3 * * * umask 077; cd /opt/wardori && docker compose exec -T db pg_dump -U wardori --clean --if-exists wardori | gzip > /var/backups/wardori-$(date +\%F).sql.gz
```

## Restore

On a new machine, get the source, put the saved `.env` in place and start only the database first. This **replaces**
what the database holds now:

```bash
docker compose stop wardori
docker compose up -d --wait db
gunzip -c wardori-2026-12-25.sql.gz | docker compose exec -T db psql -q -v ON_ERROR_STOP=1 --single-transaction -U wardori wardori > /dev/null
docker compose up -d --wait
```

Try it once on another machine before you need it.

## Upgrade

Make a backup, set `WARDORI_VERSION` in `.env` to the release you want, then:

```bash
docker compose pull wardori
docker compose up -d --wait
```

The server updates its database when it starts. An older version may not run on a newer database, so to go back,
restore the backup as well. What changed is in the [changelog](../CHANGELOG.md). If you build from source with
the override file instead, `git pull` first and build again as in the quick start.

Upgrades bring newer scanners too. Vulnerability data is refreshed by the scans themselves.

## Monitor

`GET /healthz` answers 200 with `{"status":"ok"}`, or 503 when the database cannot be reached. It needs no sign-in.

```bash
docker compose ps                     # state and health
docker compose logs -f wardori        # logs, one JSON object per line
docker system df                      # disk space
```

Set `WARDORI_SLACK_WEBHOOK` to announce new findings in a Slack channel.

## Feature flags

Under **Settings, Feature flags** an administrator turns features on and off for the whole organisation. Everything is on after
an installation or upgrade, except secrets in git history, the check of leaked keys, tickets, fix deadlines, the Slack message about those, the weekly report, automation rules and AI triage. Turning a feature off deletes no issues.

| Flag | While it is off |
|---|---|
| Start scans by hand | "Scan now" is gone. Scans that wait or run are finished |
| Daily scans | Projects are not scanned every day |
| Scans on push from GitHub | Pushes start no scan. Pushes from that time are not scanned later |
| Reports from CI | `wardori scan --push` fails with "this feature is turned off", and so do CI jobs that use it |
| Secrets in git history (off at first) | Scans on the server do not look at earlier commits. Issues already found there stay open |
| Check leaked keys (off at first) | Nobody is asked whether a key still works. While it is on, every scan sends the keys it finds to the services that issued them. A key that worked keeps its label for 30 days if a later report has no answer |
| Dependencies, Code, Secrets, Infrastructure, Licences | Scans on the server leave that kind out. Its known issues stay open. Reports from CI still have every kind |
| Upgrades | The page is gone, and the API does not offer it |
| Projects not scanned lately | Projects that were not scanned for long are not marked. The number of days is kept |
| Ignore issues in the dashboard | Only `.wardori.yml` can ignore issues. Ignored issues stay ignored and can be reopened |
| Owner of ignored issues | Nobody is named when an issue is ignored. Owners named before are hidden, and gone if somebody ignores the issue again |
| Export to CSV and HTML (with "Download report" on the overview), Copy for AI, Package list, Trends and time to fix | The dashboard and the API do not offer them |
| Tickets | No tickets are created. The links to existing ones are hidden, and come back with the flag |
| Message about new issues | Slack hears nothing about new issues |
| Weekly report (off at first) | Slack gets no weekly summary. It needs `WARDORI_SLACK_WEBHOOK`. The day and the hour, in UTC, are set below the flags. If the server is down for more than a day after that time, that week has no report |
| Automation rules (off at first) | Scans apply no rules and queue no tickets. Waiting tickets are dropped during maintenance. Issues already ignored by a rule stay ignored until their end date |
| AI triage (off at first) | Nobody can ask AI about an issue. Suggestions are hidden, and come back with the flag |

At least one kind of issue must stay on. To stop scanning, turn off the flags that start scans. Single sign-on has its own
switch on its settings page. Users, access, tokens and the audit log have no flag, and neither has the `wardori` command line.

## Automation rules

An administrator turns them on under **Settings, Feature flags** and manages them under **Settings, Automation**. Up to 50 rules
per organisation run on reports of each project's main branch:

- **Ignore temporarily** (needs **Ignore issues in the dashboard**): ignores matching open issues for 1 to 365 days with a required
  reason. Known exploited issues (CISA KEV) and leaked keys that still work are never ignored, and are reopened at once if a later
  scan marks them that way. A rule acts on an issue only once, and `.wardori.yml` policy overrides a rule. Rule ignores give no
  extra time towards fix deadlines.
- **Create a ticket** (needs **Tickets**): queues tickets for newly opened or reopened issues that stay open. Maintenance sends at
  most 10 tickets per minute across the server and 20 per rule per day, trying definite failures up to 3 times with a 15-minute
  delay between tries. It uses the same tracker settings, private-repository checks and safety rules as manual tickets.

Dashboard automation rules do not affect `wardori scan` exit codes in CI.

## AI triage

Members ask Claude, a model of Anthropic, whether an issue is likely a real problem. The answer is a suggestion with a reason
and what to check first. It ignores nothing, changes no score and no gate, and Wardori never asks by itself.

1. Set `WARDORI_SECRET_KEY` on the server. It encrypts the API key.
2. Create an API key of one workspace in the [Claude Console](https://platform.claude.com/) and enter it under **Settings, AI triage**. Choose a
   model and how many questions a day the organisation may ask, 50 unless you change it.
3. Turn on **AI triage** under **Settings, Feature flags**. The page of an issue then has **Ask AI**.

**What leaves your server:** the title, description, advice and scores of the issue, the package with its dependency path, or
the file name and the lines of code that the page shows, and which functions of a package your code uses. Wardori does not add
the names of projects, repositories, environments or people, but code and paths can contain them. Issues about leaked secrets and
licences are never sent. A secret that no scanner recognised can still be in the code of another issue.

**What it costs:** Anthropic bills your key for each question, by its length. The audit log has the number of tokens of every
suggestion. A question without a usable answer also counts towards the daily limit, and may cost money.

**Data retention:** Claude Opus 5.6 works only for accounts that let Anthropic keep requests for 30 days. With zero data
retention, choose Claude Opus 5.5 or another model of the list. If a model declines a question, Anthropic may pass it on
to another of its models; the page names the one that answered. This is not so for Claude Haiku 5.5.

Text in an issue can come from strangers and may try to influence the answer. Treat it as a second opinion, above all when it
says that something is not a problem.

## Fix deadlines

An administrator turns them on under **Settings, Feature flags** and sets the days to fix an issue by severity. Issues then show
when they must be fixed, and **Issues** has an **Overdue** filter. The time runs from the day an issue was first seen, came
back after a fix, or stopped being ignored by `.wardori.yml`. Ignoring and reopening an issue in the dashboard gives no more time.

With `WARDORI_SLACK_WEBHOOK` set, the same page turns on a daily message about issues that passed their deadline. It has
only numbers and a link. The day is counted in UTC, and a failed message is tried again after an hour, three times a day at most.

## Tickets

Members create a ticket from the page of an issue. Wardori sends the title, description, advice, project, package and file, and
a link back. It never sends code, and for a secret only the rule, the file and the commit. It does not read the ticket again, and does not
close it when the issue is fixed. An issue has one ticket. A repository that is in two environments has separate issues there,
and so separate tickets. Set a target up, then turn on the flag. A tracker on a private address needs
`WARDORI_ALLOW_PRIVATE_TICKETS=1`.

- **Jira Cloud.** Needs `WARDORI_SECRET_KEY`. An administrator enters the address, an email, an API token, the project key and the
  type of ticket under **Settings, Tickets**.
- **GitHub Issues.** Create a token that can read metadata and write issues, put it into `.env` as `WARDORI_ISSUES_TOKEN`, and run
  `docker compose up -d`. It works for the host and the organisation of `WARDORI_GIT_TOKEN_HOST` and `WARDORI_GIT_TOKEN_ORG`. Then
  choose **Allow GitHub issues** on the page of the project. Public repositories are refused.
- **GitLab.** Works with gitlab.com and your own GitLab. Needs `WARDORI_SECRET_KEY`. An administrator enters the address, one
  project such as `group/project` and an access token with the `api` scope under **Settings, Tickets**. All tickets of the
  organisation go to that project, as confidential issues; a public project is refused. Prefer a project access
  token over one of a person.
- **Redmine** 5.1 or newer. Needs `WARDORI_SECRET_KEY`. Turn on the REST API in Redmine (**Administration, Settings, API**). An
  administrator then enters the address, the identifier of one project and an API key. All tickets of the organisation go to
  that project, as private issues; a public project is refused.
  - Use the key of an account that is a member of that project only, with the rights to view and add issues and to set
    issues public or private. Without the last one Redmine creates an issue that every member of the project can read.
  - People who work on the tickets need a role that sees all issues, or Redmine hides private ones from them.
  - Redmine refuses the ticket when the project has required custom fields. It answers 500 when the project has no tracker.
  - Some signs from a report are followed by an invisible character, so that Redmine notifies nobody. Copy package names that
    start with `@` from Wardori. With the old "Markdown" format of 5.1, which Redmine 6 removed, addresses in a description
    are links; Textile and CommonMark show them as text.

- **Webhook.** For any other tracker, through a service that takes HTTP requests, such as n8n, Zapier or your own. See below.

When the other side does not answer in time, the ticket may exist or not. The page of the issue then asks to look there, and to
add the link or create the ticket again.

### Webhook

An administrator enters an https address and a signing secret under **Settings, Tickets**. Create the secret with
`echo "whsec_$(openssl rand -base64 32)"` and give it to the receiver too. **Send to webhook** on the page of an issue then
posts this, with every key present and unknown values empty:

```json
{
  "type": "ticket.create",
  "timestamp": "2026-12-28T08:00:00Z",
  "data": {
    "id": 108,
    "url": "https://wardori.example.com/issues/108",
    "title": "[High] SQL injection",
    "severity": "high",
    "project": "storefront",
    "environment": "production",
    "kind": "code",
    "rule": "wdr-js-sql-injection",
    "package": "",
    "fixedIn": "",
    "file": "src/orders.js:42",
    "resource": "",
    "description": "...",
    "howToFix": "..."
  }
}
```

- **Check the signature.** Requests follow [Standard Webhooks](https://www.standardwebhooks.com), which has libraries for many
  languages. `webhook-signature` is `v1,` and the base64 of HMAC-SHA256 over `{webhook-id}.{webhook-timestamp}.{body}`. The key
  is what follows `whsec_`, decoded from base64.
- **Answer** with a 2xx status within 20 seconds. To show a link in Wardori, answer `{"url": "https://..."}`. It must start with
  the address an administrator entered for links; other links are ignored. After 3xx or 4xx the ticket can be sent again. After 5xx
  or no answer Wardori says that the ticket may exist.
- **Create one ticket per `webhook-id`.** It stays the same when somebody sends the issue again. Remember it only once the ticket
  exists, or a second try after a failure does nothing.
- **Treat every text as untrusted.** It comes from the scanned code and from reports. Escape it for the place it goes to.
- Wardori cannot tell who reads what the receiver creates. Do not send vulnerabilities to a public place.
- Put secrets into the signature, not into the address: that is stored unencrypted, and other administrators can see it. Logs have
  only its host.
- Slack and Teams do not accept this format directly.

`WARDORI_ALLOW_PRIVATE_TICKETS=1` lets administrators send these requests to any https address in your network.

## Without Docker

The `wardori` program contains the server. You need PostgreSQL 17 with an empty database, and git:

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
export WARDORI_DATABASE_URL='postgres://wardori:PASSWORD@127.0.0.1:5432/wardori?sslmode=disable'
export WARDORI_SECRET_KEY="$(openssl rand -base64 32)"   # create once, then keep
wardori user create you@example.com
wardori serve
```

Run it as a user of its own that can read nothing else: it clones and reads code you may not trust. The container
does this for you, so prefer it when you can. Every variable is in the [configuration reference](configuration.md).

## Harden

- Leave port 8686 on 127.0.0.1 and reach it through the proxy only.
- Give people the organisation role `none` and grant access by project: [sign-in and access](sign-in.md).
- Give `WARDORI_GIT_TOKEN` read access to the repositories you scan, and nothing else.
- Give `WARDORI_ISSUES_TOKEN` the right to write issues, in private repositories only, and nothing else.
- Leave `WARDORI_ALLOW_PRIVATE_TICKETS` off unless your tracker is internal, for the same reason as the next one.
- Leave `WARDORI_ALLOW_PRIVATE_GIT` off unless your git server is internal. It lets members make the server connect
  to addresses in your network.
- Organisations on one server share the webhook secret, the Slack channel and the login limits. Run separate servers
  for groups that must not affect each other.

## Remove

```bash
docker compose down          # stop, keep the data
docker compose down -v       # stop and DELETE all findings, users and settings
```

## Problems

| What you see | What to do |
|---|---|
| `set POSTGRES_PASSWORD in .env` | The settings are missing: do the second step of the quick start. |
| `password authentication failed` | `.env` changed after the first start. Put the old `POSTGRES_PASSWORD` back. |
| Port 8686 is in use | In `docker-compose.yml` change `127.0.0.1:8686:8686`, for example to `127.0.0.1:8690:8686`, and set `WARDORI_PUBLIC_URL`. |
| Sign-in works, then the page asks again | `WARDORI_PUBLIC_URL` starts with https but you opened http. Secure cookies need https. |
| 413 when sending results | The proxy limits the size of requests. Raise it, as in the nginx example. |
| Everybody hits the login limit together | Set `WARDORI_TRUSTED_PROXIES`. The log names the address to add. |
| `no space left on device` | `docker system df` shows what uses it. The build cache can go: `docker builder prune`. |
