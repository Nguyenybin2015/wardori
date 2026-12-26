# Install the command line

[Tiếng Việt](install.vi.md)

Linux and macOS are supported; on Windows use WSL2. You need about 3 GB of free disk space, most of it for
vulnerability data.

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
```

This installs `wardori` to `~/.local/bin` and downloads the scanners. To update later, run `wardori update`
(or `wardori update --check` to check without changing anything).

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

## First scan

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

## Verify a download

Release archives and the container image are built by the release workflow in this repository and covered by a
build provenance attestation; the image is also signed with Cosign (keyless, through Sigstore). Replace
`v0.2.0` below with the version you downloaded.

The image, with Cosign:

```bash
cosign verify \
  --certificate-identity-regexp '^https://github\.com/Nguyenybin2015/wardori/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/nguyenybin2015/wardori:v0.2.0
```

The image, with the GitHub CLI:

```bash
gh attestation verify oci://ghcr.io/nguyenybin2015/wardori:v0.2.0 --repo Nguyenybin2015/wardori
```

A release archive you downloaded from the releases page, with the GitHub CLI, and against `checksums.txt`
from the same release:

```bash
gh attestation verify wardori_linux_amd64.tar.gz --repo Nguyenybin2015/wardori
sha256sum --check --ignore-missing checksums.txt
```

A verification failure means the file or image was not produced by this repository's release workflow.
Do not run it; download it again from the release page, and report it if it still fails.

## Next

- [Run it in CI](ci.md) on every pull request.
- [Host the dashboard yourself](self-hosting.md) to track findings over time and as a team.
- [Configure the policy](configuration.md#policy-wardoriyml): what fails a build, what is ignored and until when.

## Problems

| What you see | What to do |
|---|---|
| `versions are not pinned by a lockfile` | Create the lockfile (for example `npm install --package-lock-only`) and scan again. |
| `scan incomplete` | A scanner failed; the message names it. Try `wardori tools install`. |
| `no space left on device` | Free some space. Trivy keeps its data in `~/.cache/trivy`. |
