# Roadmap

Nothing here is dated or a commitment; the [issue tracker](https://github.com/dyokto/y509/issues) is the source of truth.

y509 answers two questions: *does this chain verify*, and *was it served correctly*. A check belongs here only if it predicts a client failure. It is not a general TLS scanner.

Current release: v1.21.0. Landscape last reviewed 2026-09-17.

## Why it exists

- Browsers fetch or cache missing intermediates; curl, Go, Java, Python and Node do not. The same chain works in a browser and fails in a client.
- Over a third of organisations had an expiry outage in the past year (DigiCert, September 2026).
- What is served can differ from what was issued after a rotation, and cert-manager leaves that out of scope.
- `openssl s_client` exits 0 when verification fails. SSL Labs cannot reach an internal host.
- Certificate lifetimes are shrinking: 200 days today, 100 from 2027-03-15. That leaves less slack for a missed renewal.
- PCI DSS 4.0.1 has required a certificate inventory since 2025-03-31, and post-quantum migration needs one too.

## Next

Some of the presentation rules below are not met yet. `redundant root` gives no explicit fix. `validate` does not name the verifier or the trust source. The landing page lists none of the subcommand flags.

## Keeping up with X.509

A valid certificate must render completely. A malformed one is a finding.

### Findings on the served chain

- `presentation.findings` reports `missing issuer`, `redundant root`, `out of order`, `duplicate` and `unrelated`, judged on the chain as sent and gated by `fail-on: mis-served`. A missing issuer carries the AIA URL to fetch it from. `missing issuer`, `out of order`, `duplicate` and `unrelated` say why and what to change in the served chain.
- A block that does not parse is listed under `unparsed` and in the TUI, never dropped.
- `advisories` reports `no AIA`, and `no CRL pointer` for a certificate that is neither short-lived nor has an OCSP URL. A missing OCSP URL is never a finding. Advisories fail no gate.

### Revocation

Stapled responses are judged under `revocation`, gated by `fail-on: revocation`.

`validate --check-crl` is opt-in. It fetches the CRL each certificate in the verified path points at, anchor excluded, over HTTP only. It checks the CRL's signature against the issuer and that its issuing distribution point covers the certificate, then reports `revoked in CRL`, `stale CRL`, `CRL signature invalid`, `CRL out of scope` or `CRL unavailable` under `revocation`. `revocation.crl` lists every certificate checked, good ones included.

A CRL that verified is cached under the user cache directory for up to an hour, never past `nextUpdate`, and re-verified each time; one that no longer verifies is refetched. OCSP is not fetched.

### Conformance and policy

The conformance checks are hand-rolled rather than taken from zlint, which mostly checks a CA's obligations and predicts no client failure. `conformance`, gated by `fail-on: conformance`, reports:

- a SHA-1 or MD5 signature
- RSA under 2048 bits, ECDSA on P-224, or DSA
- a CN-only server certificate
- a SAN entry with the wrong class, constructed bit or tag, which Go skips but a tag-number-only parser reads as a name, as in Istio's GHSA-jjv7-h974-mjch
- a SPIFFE ID in a dNSName or rfc822Name
- a served precertificate, and any critical extension Go does not process, which covers a leaf's `acmeIdentifier`

`nameConstraints` or `policyConstraints` on a leaf is not reported: RFC 5280 forbids it, but no client is known to reject it.

`validate --policy fips` reports `unapproved signature` and `unapproved key` under `policy`, against the rules Go's `fips140=only` mode enforces. It is opt-in, since only FIPS-mode clients reject these. `validate --policy pqc` accepts only ML-DSA or SLH-DSA signatures and ML-DSA, SLH-DSA or ML-KEM keys. `fips` accepts ML-KEM keys too.

### Post-quantum certificates

The floor is Go 1.27, which decodes ML-DSA itself. A signature or key algorithm Go does not know is named from its OID (`RawSignatureAlgorithm`, the SPKI): all twelve SLH-DSA parameter sets, or `unknown (OID …)`. Composite ML-DSA waits for its OIDs to leave draft. The FreeBSD port needs `USES=go:1.27,modules` from the release that raised the floor.

Large certificates are normal here: an ML-DSA-87 signature is 4,627 bytes, SLH-DSA-256f 49,856. Private CAs issue them today.

### Certificate Transparency, offline

The Misc tab and `chain[].scts` list the embedded SCTs, naming each log, its operator and state from a bundled copy of Google's `all_logs_list.json`.

For a chain trusted through the system store that carries at least one SCT, `validate` reports `insufficient SCTs` under `conformance` against Chrome's CT policy. It counts embedded and TLS-delivered SCTs whose signatures verify against the bundled log keys. SCTs in a stapled OCSP response are not read.

The check stops 70 days after the bundled list's date, as Chrome's does. `make ct-logs` refreshes the list, and a scheduled workflow keeps main's copy fresh, but a binary only carries the list it was released with. Release at least every 60 days and run `make ct-logs` before tagging.

### Trust store paths

`y509 paths` builds every path against dated, bundled snapshots of the curl, certifi, Debian, OpenJDK and Chrome stores and gives a reason per store: root absent, cross-sign not sent, cross-sign outside validity, EKU, name constraints. For Chrome it also reports a P-256 CA, which Chrome rejects from 2027-03-15. `make trust-stores` regenerates the data from pinned sources.

Next: more snapshots (Android, Apple, Microsoft), NSS distrust-after dates, and CCADB intermediates bundled rather than passed with `--intermediates`.

### Display and JSON

- The Misc tab and `chain[].extensions` list every extension by name or OID, with the critical bit, and name Must-Staple.
- A DNS SAN or common name with an `xn--` label is shown with its Unicode form, and a Unicode common name with its `xn--` form, in the TUI, the SAN text and `chain[].idns`. Search matches either form. A name that fails the IDNA lookup rules, such as an `xn--` label that does not decode, is labelled `invalid IDN`, with the reason in `idns[].error`. Columns are sized by display width (`uniseg`), so CJK names line up.
- `chain[]` carries `keyUsage`, `extKeyUsage`, `basicConstraints`, `subjectKeyId`, `authorityKeyId`, `caIssuers`, `ocspServers` and `crlDistributionPoints`, the Usage and Endpoints sections and the key identifiers of the Misc tab.
- `chain[].exceedsCabMaxLifetime` judges a leaf against the CA/Browser Forum maximum for its own `NotBefore`.
- A `9999-12-31T23:59:59Z` `NotAfter` reads as "no expiry" in the TUI, "never" in `inventory` and `FormatValidity`, and as `noExpiry` in JSON, instead of a countdown that `time.Duration` saturated at 106,751 days.

### Watching

Merkle Tree Certificates are experimental. TLS trust anchor identifiers are near approval. They make serving different chains to different clients correct, so design for it now.

## Presentation rules

- There are two severities: "does not verify" blocks, and "verifies but fragile" advises. They use different words and different colours.
- A finding is a short phrase from a fixed vocabulary ("missing issuer"), one clause of why, and the fix. Never a bare boolean or a colour alone.
- Say which verifier answered, and whether it fetched anything to get there.
- Label what cannot be decoded, such as `unrecognized extension (OID 1.2.3.4, 47 bytes)`. Never stay silent.
- Put actionable things first: footer hints, then the `?` overlay, then the docs.
- Truncate with a marker, never hide.
- Anything shown is reachable as JSON.
- A change to tabs, flags or constants also needs the landing page, man page and completions updated, since they copy them.

## Later

- The README and `docs/guide/install.md` list winget, nixpkgs and the AUR; the landing page still shows only Homebrew, Scoop and `go install`.
- One shared helper for malformed-certificate fixtures, instead of every package building its own.

## Non-goals

- No TLS scanning. Use `testssl.sh` or `sslyze` for ciphers and protocols.
- No AIA chasing. It would hide the exact misconfiguration y509 exists to find. Opt-in CRL checks are allowed because they do not repair the chain.
- No verifying of client, code signing or S/MIME chains. The question is what a TLS client accepts from a server.
- No issuance: no CA, no key generation, no CSRs.
- Nothing mutates a remote.
- No second certificate parser. Read raw ASN.1 only where `crypto/x509` stops: to find the certificates in a container, to read the SAN forms it drops, and to rebuild the TBS for SCT verification.
