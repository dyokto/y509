<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/y509.png" width="96" alt="y509">

# y509

[![Test](https://github.com/dyokto/y509/actions/workflows/test.yml/badge.svg)](https://github.com/dyokto/y509/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

A TUI for X.509 certificate chains. It checks whether a chain verifies, and separately whether it was *served* correctly: missing intermediates, redundant roots, wrong order. That second check explains "works in the browser, breaks in `curl`".

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="y509 opens a five-certificate bundle: the list shows one leaf expired and one with 4 days left, validating the leaf says the chain links up to a root that is not in the system trust store, and the Findings tab reports a redundant root and leaf-not-first order" src="demo/demo-light.gif" width="800">
</picture>

> [!IMPORTANT]
> y509 is past 1.0 and in maintenance: releases carry fixes and updates for spec changes.

Docs: <https://dyokto.github.io/y509/docs/>. The [quick start](docs/quickstart.md) runs `y509 validate` on a chain with a missing intermediate, one sent in the wrong order, and a correct one, offline.

## Install

```bash
# Homebrew (macOS)
brew install kanywst/tap/y509

# FreeBSD
pkg install y509

# Nix
nix profile install nixpkgs#y509

# Arch Linux (AUR)
yay -S y509-bin

# Go 1.27+
go install github.com/dyokto/y509/cmd/y509@latest
```

```powershell
# Windows
scoop bucket add kanywst https://github.com/kanywst/scoop-bucket
scoop install kanywst/y509

# or
winget install kanywst.y509
```

[docs/guide/install.md](docs/guide/install.md) covers the module path change from `kanywst/y509`, release binaries and packages, Windows and FreeBSD.

## Usage

```bash
y509 cert-chain.pem                       # a file (PEM, DER or PKCS#7)
y509 example.com:443                      # a live server
y509 smtp.example.com:587 --starttls smtp # ...behind STARTTLS
cat chain.pem | y509                      # stdin
kubectl get secret tls -o json | y509     # a Kubernetes TLS secret
```

PKCS#7, PKCS#12 and Kubernetes TLS secrets are detected by content. An existing file path is read as a file; anything else is an address. [docs/guide/usage.md](docs/guide/usage.md) has every input and STARTTLS protocol.

| Task | Command | Docs |
| --- | --- | --- |
| Inspect a server's chain in the order it was sent, even a broken one (the TUI handshake verifies nothing) | `y509 example.com:443` | [Live servers](docs/guide/usage.md#live-servers) |
| Compare two chains by SHA-256 of their DER; exits 1 when they differ | `y509 diff before.pem after.pem` | [Comparing two chains](docs/guide/usage.md#comparing-two-chains) |
| Validate from a script; exits 0 for a trusted chain, 1 for a self-anchored or broken one | `y509 validate chain.pem` | [Validating from a script](docs/guide/validate.md) |
| Find a missing intermediate, a redundant root or wrong order, from what was actually sent | `y509 validate example.com:443` | [How the chain was served](docs/guide/validate.md#how-the-chain-was-served) |
| Add FIPS or post-quantum policy checks (`--policy fips` or `pqc`), or CRL checks (`--check-crl`) | `y509 validate example.com:443 --policy fips` | [Validating from a script](docs/guide/validate.md) |
| Check whether the chain validates against the dated trust store snapshots bundled in the binary (curl, certifi, Debian, OpenJDK, Chrome Root Store) | `y509 paths example.com:443` | [Other clients' trust stores](docs/guide/paths.md) |
| Get the full result as JSON on stdout, errors on stderr | `y509 validate example.com:443 --json` | [Machine-readable output](docs/guide/json.md) |
| List key, signature and expiry per certificate, without verifying | `y509 inventory chain.pem --csv` | [Taking an inventory](docs/guide/usage.md#taking-an-inventory) |
| Check a server from GitHub Actions, including a scheduled monitor | `uses: dyokto/y509@v1` | [GitHub Actions](docs/guide/github-action.md) |

```yaml
- uses: dyokto/y509@v1
  with:
    target: example.com:443
    fail-on: untrusted,mis-served,expiring
```

## What it does not do

- Test ciphers or protocol versions. It is not a TLS scanner; use [testssl.sh](https://github.com/testssl/testssl.sh) or [sslyze](https://github.com/nabla-c0d3/sslyze) for that.
- Fetch a missing intermediate from the AIA URL. Filling the gap would hide the misconfiguration y509 is there to find.
- Issue or change anything: no CA, no key generation, no CSRs, and nothing on a remote is modified.

`openssl s_client -showcerts` prints the same chain, and exits 0 when verification fails. y509 sets its exit code from the result and says what is wrong with how the chain was served. The full list of non-goals is in [ROADMAP.md](ROADMAP.md#non-goals).

## Keybindings

`?` in the TUI shows them all. The table is in [docs/guide/tui.md](docs/guide/tui.md#keybindings).

## Configuration

`~/.y509.yaml` sets the expiry warning window and the colours (Catppuccin Mocha by default). See [docs/guide/tui.md](docs/guide/tui.md#configuration).

## Verifying releases

Releases include a Sigstore-signed `checksums.txt`, an SPDX SBOM per archive and SLSA build provenance. For v1.19.0:

```bash
gh release download v1.19.0 -R dyokto/y509 -p 'y509-1.19.0-checksums.txt*' -p 'y509-1.19.0-linux-amd64.tar.gz'

cosign verify-blob \
  --bundle y509-1.19.0-checksums.txt.sigstore.json \
  --certificate-identity https://github.com/dyokto/y509/.github/workflows/release.yml@refs/tags/v1.19.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  y509-1.19.0-checksums.txt
sha256sum --ignore-missing -c y509-1.19.0-checksums.txt
gh attestation verify y509-1.19.0-linux-amd64.tar.gz -R dyokto/y509
```

Releases from before the move to `dyokto`, and v1.0.2 and earlier, verify differently: see [docs/guide/verify-releases.md](docs/guide/verify-releases.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before sending a patch, and [ROADMAP.md](ROADMAP.md) for plans and non-goals.

```bash
make build       # Build with version info
make test        # Run tests
make lint        # Run golangci-lint
make vulncheck   # Run govulncheck
```

## Security

Report a vulnerability through a [draft advisory](https://github.com/dyokto/y509/security/advisories/new), not a public issue. [SECURITY.md](SECURITY.md) has what to include and what to expect.

## License

Apache License 2.0

Built on the [Charm](https://charm.sh) v2 stack: [Bubble Tea](https://charm.land/bubbletea/v2), [Lip Gloss](https://charm.land/lipgloss/v2), [Bubbles](https://charm.land/bubbles/v2), [huh](https://charm.land/huh/v2).
