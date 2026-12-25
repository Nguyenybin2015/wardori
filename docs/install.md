# Installing Wardori

[Tiếng Việt](install.vi.md)

Every block can be copied and run as a whole. Linux and macOS are supported; on Windows use WSL2.

| You want | Do parts |
|---|---|
| To scan on your machine | 1, 2 |
| A dashboard for a team | 1, 2, 3, 4 |
| Single sign-on and access control | 5, 6 |
| Scans in CI | 7 |

Free disk space: about 3 GB for the command line, 10 GB with the dashboard in Docker.

## 1. Install the command line

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
```

This installs `wardori` to `~/.local/bin` and downloads the scanners. Run it again to update.

To build from source instead, get the code and have Go 1.27 and Node 22 ready:

```bash
git clone https://github.com/Nguyenybin2015/wardori
cd wardori
```

To install Go on Linux x86-64:

```bash
curl -fsSLO https://go.dev/dl/go1.27.5.linux-amd64.tar.gz
mkdir -p ~/.local/opt/go1.27.5
tar -xzf go1.27.5.linux-amd64.tar.gz -C ~/.local/opt/go1.27.5 --strip-components=1
rm go1.27.5.linux-amd64.tar.gz
export PATH="$HOME/.local/opt/go1.27.5/bin:$PATH"
```

Build and install:

```bash
make install
```

If the shell says `command not found: wardori`:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc    # zsh: ~/.zshrc
export PATH="$HOME/.local/bin:$PATH"
```

## 2. First scan

```bash
cd /path/to/your/project
wardori init
wardori scan .
```

The first scan is slower, because it downloads vulnerability data (about 2 GB unpacked).

```bash
wardori scan . -o html=report.html      # a report for the browser
wardori scan . --only secret            # leaked passwords and keys only
wardori container nginx:latest          # a container image
wardori sbom . -o sbom.json             # software bill of materials
wardori fix .                           # show the upgrade plan
wardori fix . --apply                   # edit the files; run your tests afterwards
```

Exit codes: 0 clean, 1 the policy is violated, 2 the scan is incomplete.

A `WARNING` line names what could not be checked, such as a `package.json` without a lockfile. With `--strict`
those cases exit with 2 as well.

To scan without a network: scan once online, run `wardori tools update-db .`, then use
`wardori scan . --offline`.

## 3. Run the dashboard

Run this and the server steps below inside the Wardori source:

```bash
git clone https://github.com/Nguyenybin2015/wardori
cd wardori
```

```bash
cp .env.example .env
chmod 600 .env
sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|; s|^WARDORI_SECRET_KEY=.*|WARDORI_SECRET_KEY=$(openssl rand -base64 32)|" .env && rm .env.bak
docker compose up -d --build
docker compose ps
```

Run this block **once**. Running it again changes the password in `.env`, and the server can no longer open its
database. Keep a copy of `.env` in a safe place.

Create an administrator (12 characters or more; the password is visible while you type):

```bash
docker compose exec wardori wardori user create you@example.com --org default
```

Open <http://localhost:8686> and sign in.

## 4. Send results to the dashboard

Create a key under **Settings > API tokens**, then:

```bash
export WARDORI_URL=http://localhost:8686
export WARDORI_TOKEN=wdr_paste_your_key
wardori scan . --push
```

The dashboard can also clone and scan a repository: **Projects > Add project**, then paste its `https://...` address.
A private repository needs the organisation-wide member role and a read-only `WARDORI_GIT_TOKEN` in `.env`,
followed by `docker compose up -d`.

### A key for one project

On the project page, choose **Create scan key**. The key can only send results to that project and environment;
anything else is refused (403). Save it at once, because it is shown only once.

```bash
export WARDORI_TOKEN=wdr_paste_your_key
wardori scan . --project "acme/shop" --env production --push
```

## 5. Single sign-on

You need `WARDORI_SECRET_KEY` in `.env` (part 3 created it) and a `WARDORI_PUBLIC_URL` that matches the
address people open.

1. Open **Settings > Single sign-on** and copy the **Redirect URL**. Register exactly this address, without
   wildcards.
2. Create a confidential OIDC web application at your identity provider and note its client ID and secret.
3. Enter the issuer:

   | Provider | Issuer | Groups |
   |---|---|---|
   | Google Workspace | `https://accounts.google.com` | Google sends no groups: assign people in Wardori. Allowed domains is required. |
   | Microsoft Entra ID | `https://login.microsoftonline.com/TENANT_ID/v2.0` | Add a groups claim with "Groups assigned to the application". It holds group IDs. |
   | Okta | `https://YOUR-ORG.okta.com` | Add a groups claim to the application |
   | Keycloak | `https://keycloak.example.com/realms/REALM` | Add a "Group Membership" mapper and turn "Full group path" off |

4. Leave **Default role** at `none`, save, and try to sign in from a private window.
5. Turn on **Require SSO** only after that works. Administrators with a password can still sign in, in case the
   provider fails; keep at least one such account.

For Keycloak on a private network, set `WARDORI_ALLOW_PRIVATE_SSO=1` in `.env` and run `docker compose up -d`.

Only Keycloak has been tested end to end. Reports about the other providers are welcome.

## 6. Access by project and environment

1. **Settings > Environments**: development, staging and production exist already.
2. **Settings > Groups**: create groups. To match an SSO group, enter its name (its ID for Entra).
3. **Settings > Access > Add a grant**: choose a group, role, project and environment.

| Who | Role | Project | Environment |
|---|---|---|---|
| Backend | member | `acme/shop*` | development |
| Backend | viewer | `acme/shop*` | production |
| Security | member | all | all |

Give people the organisation role `none`; any other role applies to every project. **Users > View access** shows
what a person can really do. Details: [access.md](access.md).

## 7. CI

Replace `COMMIT_SHA` below with the full commit hash of a [release](https://github.com/Nguyenybin2015/wardori/releases),
not `main`: the action receives your token. In the repository to scan, create
`.github/workflows/wardori.yml`:

```yaml
name: wardori
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Nguyenybin2015/wardori@COMMIT_SHA
        with:
          comment: "true"
          url: ${{ vars.WARDORI_URL }}
          token: ${{ secrets.WARDORI_TOKEN }}
```

On a pull request `.wardori.yml` is read from the base branch, so a change cannot relax its own check. Leave out
`url` and `token` if you have no dashboard. Otherwise the CI machine must reach it over https. For GitLab, see
`deploy/gitlab-ci.yml`.

## 8. On a server

Port 8686 is open to the machine itself only. Put a reverse proxy with TLS in front, for example Caddy
(`/etc/caddy/Caddyfile`):

```
wardori.example.com {
    reverse_proxy 127.0.0.1:8686
}
```

Set `WARDORI_PUBLIC_URL=https://wardori.example.com` in `.env`. Also declare the proxy, so that login limits
see the real client addresses. This prints the value for `WARDORI_TRUSTED_PROXIES`:

```bash
docker network inspect "$(docker compose ps -q wardori | xargs docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}}{{end}}')" -f '{{(index .IPAM.Config 0).Gateway}}/32'
```

Put it in `.env` and run `docker compose up -d`. All settings: [configuration.md](configuration.md).

## 9. Operation

```bash
docker compose logs -f wardori                                                  # logs
docker compose exec -T db pg_dump -U wardori wardori | gzip > backup.sql.gz   # backup
docker compose up -d --build                                                      # upgrade
docker compose down                                                               # stop, keep the data
```

`docker compose down -v` **deletes all data**.

## Common problems

| What you see | What to do |
|---|---|
| `versions are not pinned by a lockfile` | Create the lockfile (for example `npm install --package-lock-only`) and scan again. |
| `scan incomplete` | A scanner failed; the message names it. Try `wardori tools install`. |
| `no space left on device` | Free some space. Trivy keeps its data in `~/.cache/trivy`. |
| Port 8686 is in use | Change `127.0.0.1:8686:8686` in `docker-compose.yml`, for example to `127.0.0.1:8690:8686`, and `WARDORI_PUBLIC_URL`. |
| `password authentication failed` | `.env` changed after the first start. Restore the old `POSTGRES_PASSWORD`. |
