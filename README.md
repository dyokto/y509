<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/y509.png" width="96" alt="y509">

# y509

[![Test](https://github.com/dyokto/y509/actions/workflows/test.yml/badge.svg)](https://github.com/dyokto/y509/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

A certificate chain can verify even when the server sends the certificates in the wrong order. y509 is a TUI and CLI for X.509 chains. It checks trust and presentation separately. If a site works in your browser but fails in `curl`, look for a missing intermediate in the chain the server sent.

> [!IMPORTANT]
> y509 is past 1.0 and in maintenance: releases carry fixes and updates for spec changes.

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

## Try it offline

From a [y509 checkout](docs/quickstart.md) with Go, Make, y509 and jq installed, compare two copies of the same chain.

```sh
make quickstart-certs
dir=testdata/quickstart
y509 validate "$dir/wrong-order.pem" --roots "$dir/root.pem" --json | jq '.presentation.ok'
y509 validate "$dir/chain.pem" --roots "$dir/root.pem" --json | jq '.presentation.ok'
```

| Chain | First certificate | `y509 validate` exit | `presentation.ok` |
| --- | --- | --- | --- |
| `wrong-order.pem` | Intermediate | `0` | `false` |
| `chain.pem` | Leaf | `0` | `true` |

Serve the leaf first, followed by its intermediates. In Bash CI steps, enable `set -o pipefail` and use [`jq -e`](docs/quickstart.md#a-chain-in-the-wrong-order) to catch presentation failures as well as trust failures.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="y509 opens a five-certificate bundle: the list shows one leaf expired and one with 4 days left, validating the leaf says the chain links up to a root that is not in the system trust store, and the Findings tab reports a redundant root and leaf-not-first order" src="demo/demo-light.gif" width="800">
</picture>

## Usage

[Documentation](https://dyokto.github.io/y509/docs/) · [Quick start](docs/quickstart.md)

```bash
y509 cert-chain.pem                       # a file (PEM, DER or PKCS#7)
y509 example.com:443                      # a live server
y509 smtp.example.com:587 --starttls smtp # ...behind STARTTLS
cat chain.pem | y509                      # stdin
kubectl get secret tls -o json | y509     # a Kubernetes TLS secret
```

PKCS#7, PKCS#12 and Kubernetes TLS secrets are detected by content. [docs/guide/usage.md](docs/guide/usage.md) has every input, STARTTLS, `diff` and `inventory`.

### Live servers

An existing file path is read as a file; anything else is an address. The TUI handshake verifies nothing, so a broken chain can still be inspected, in the order the server sent it. See [live servers](docs/guide/usage.md#live-servers).

### Comparing two chains

`y509 diff` matches certificates by SHA-256 of their DER and exits 1 when the chains differ. See [comparing two chains](docs/guide/usage.md#comparing-two-chains).

### Validating from a script

`y509 validate` exits 0 for a chain that verifies against the trust store (or `--roots`) and 1 for one that is self-anchored or broken. `--policy fips|pqc` and `--check-crl` add checks. See [docs/guide/validate.md](docs/guide/validate.md).

### How the chain was served

A chain can verify and still break `curl`, Go and Java: a missing intermediate, a redundant root, wrong order. y509 reports that from what was actually sent. See [how the chain was served](docs/guide/validate.md#how-the-chain-was-served).

### Will it validate on that client?

`y509 paths` builds every path from the leaf to the roots of dated trust store snapshots bundled in the binary (curl, certifi, Debian, OpenJDK, Chrome Root Store) and says per store whether the chain validates as sent. See [checking other clients' trust stores](docs/guide/paths.md).

### Machine-readable output

`validate --json` prints the full result to stdout and nothing else; errors go to stderr. `presentation`, `conformance`, `revocation` and `policy` each carry their own `ok`. See [docs/guide/json.md](docs/guide/json.md).

### Taking an inventory

`y509 inventory` lists key, signature and expiry per certificate, as a table, CSV or JSON, without verifying anything. See [taking an inventory](docs/guide/usage.md#taking-an-inventory).

### GitHub Actions

```yaml
- uses: dyokto/y509@v1
  with:
    target: example.com:443
    fail-on: untrusted,mis-served,expiring
```

Inputs, outputs and a scheduled monitor: [docs/guide/github-action.md](docs/guide/github-action.md).

## Keybindings

`?` in the TUI shows them all. The table is in [docs/guide/tui.md](docs/guide/tui.md#keybindings).

## Configuration

`~/.y509.yaml` sets the expiry warning window and the colours (Catppuccin Mocha by default). See [docs/guide/tui.md](docs/guide/tui.md#configuration).

## Development

Built on the [Charm](https://charm.sh) v2 stack: [Bubble Tea](https://charm.land/bubbletea/v2), [Lip Gloss](https://charm.land/lipgloss/v2), [Bubbles](https://charm.land/bubbles/v2), [huh](https://charm.land/huh/v2).

```bash
make build       # Build with version info
make test        # Run tests
make lint        # Run golangci-lint
make vulncheck   # Run govulncheck
```

See [ROADMAP.md](ROADMAP.md) for plans and non-goals, and [CONTRIBUTING.md](CONTRIBUTING.md) before sending a patch.

## Verifying releases

Check the [release notes](https://github.com/dyokto/y509/releases) before upgrading a pinned CI version. Only the [latest release](SECURITY.md#supported-versions) receives fixes.

Releases include a Sigstore-signed `checksums.txt`, an SPDX SBOM per archive and SLSA build provenance. The `cosign` and `gh attestation` commands, for releases before and after the move to `dyokto`, are in [docs/guide/verify-releases.md](docs/guide/verify-releases.md).

## License

Apache License 2.0
