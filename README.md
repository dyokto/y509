<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/y509.png" alt="y509" width="150" align="right">
<!-- /site:skip -->

# y509

[![Test](https://github.com/dyokto/y509/actions/workflows/test.yml/badge.svg)](https://github.com/dyokto/y509/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

y509 is a TUI and CLI for X.509 certificate chains. It checks two things separately: whether the chain is trusted, and whether the server sent it correctly. If a site works in your browser but fails in `curl`, the server is probably not sending an intermediate certificate. [TLS certificate errors by client](docs/guide/errors.md) lists the messages.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="y509 opens a five-certificate bundle: the list shows one leaf expired and one with 4 days left, validating the leaf says the chain links up to a root that is not in the system trust store, and the Findings tab reports a redundant root and leaf-not-first order" src="demo/demo-light.gif" width="800">
</picture>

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

A chain can be trusted even when the server sends its certificates in the wrong order. From a [y509 checkout](docs/quickstart.md) with Go, Make, y509 and jq installed, compare two copies of the same chain:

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

## Usage

[Documentation](https://dyokto.github.io/y509/docs/) · [Quick start](docs/quickstart.md)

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
- Fetch a missing intermediate from the AIA URL. That would hide the misconfiguration.
- Verify a client, code signing or S/MIME chain. `validate` and `paths` ask what a TLS client accepts from a server.
- Issue or change anything: no CA, no key generation, no CSRs, and nothing on a remote is modified.

The full list of non-goals is in [ROADMAP.md](ROADMAP.md#non-goals).

## Keys and configuration

`?` in the TUI shows the keys. `~/.y509.yaml` sets the expiry warning window and the colours. Both are described in [docs/guide/tui.md](docs/guide/tui.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before sending a patch, and [ROADMAP.md](ROADMAP.md) for plans.

## Security

Report a vulnerability through a [draft advisory](https://github.com/dyokto/y509/security/advisories/new), not a public issue. [SECURITY.md](SECURITY.md) has what to include and what to expect.

## Verifying releases

Check the [release notes](https://github.com/dyokto/y509/releases) before upgrading a pinned CI version. Only the [latest release](SECURITY.md#supported-versions) receives fixes.

Releases include a Sigstore-signed `checksums.txt`, an SPDX SBOM per archive and SLSA build provenance. The `cosign` and `gh attestation` commands, for releases before and after the move to `dyokto`, are in [docs/guide/verify-releases.md](docs/guide/verify-releases.md).

## License

Apache License 2.0
