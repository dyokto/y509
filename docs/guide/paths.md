# Checking other clients' trust stores

`validate` answers for the machine you run it on. `paths` answers for other clients: it builds every path from the leaf to the roots of each bundled trust store snapshot (curl, certifi, Debian, OpenJDK, Chrome Root Store) and says per store whether the chain validates as sent.

```bash
y509 paths example.com:443
y509 paths chain.pem --store curl,debian-12 --at 2026-04-01
y509 paths --list-stores
```

```text
$ y509 paths letsencrypt.org:443 --store curl-2021-10-26,curl-2026-12-03,debian-12
STORE            VERSION           RESULT
curl-2021-10-26  2021-10-26        ✅ validates
curl-2026-12-03  2026-12-03        ✅ validates
debian-12        20230311+deb12u1  ✅ validates
```

| Verdict | Exit | Meaning |
| :--- | :--: | :--- |
| validates | 0 | a path exists from what the server sent |
| needs intermediate | 1 | a path exists only through a bundled intermediate or cross-sign the server did not send |
| fails | 1 | no path to this store's roots |

`paths` also exits 1 when a certificate block in the input cannot be read, and refuses input that holds more than one chain.

## P-256 CAs in Chrome

From 2027-03-15 Chrome (164 and later) [rejects a chain to a Chrome Root Store root](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) if any CA certificate in it, root and cross-signs included, has an ECDSA P-256 key. Until then the Chrome store validates such a chain with a `P-256 CA` finding, unless a path without one does as well. A P-256 leaf is not reported, and neither is a private PKI, which has no path to a Chrome root.

```text
$ y509 paths example.com:443 --store chrome
...
chrome-45 (Chrome Root Store 45): validates
  path 1: example.com [sent] -> Cloudflare TLS Issuing ECC CA 3 [sent] -> SSL.com TLS Transit ECC CA R2 [sent] -> SSL.com TLS ECC Root CA 2022 [store]
  • P-256 CA: Cloudflare TLS Issuing ECC CA 3 (issued by SSL.com TLS Transit ECC CA R2) has an ECDSA P-256 key, and this store's client rejects any path with a P-256 CA from 2027-03-15; the leaf expires first, on 2027-02-22, so renew it from a CA without P-256 in its chain
```

The finding leaves the exit status at 0. `--at 2027-03-15` checks the chain as of the cut-off, if the leaf is still valid then.

## Limits

Sources, versions and hashes of every snapshot are in [`PROVENANCE.md`](../../internal/truststore/data/PROVENANCE.md); `make trust-stores` regenerates them. Where results can differ from the real client:

- Paths are built by Go's `crypto/x509`, not the client's own verifier.
- Revocation, NSS distrust-after dates and OpenJDK distrust policies are not checked. Chrome constraints are those of the newest Chrome.
- Trust bits other than serverAuth are known only for Debian.
- A distrust-after date is compared with the leaf's `notBefore`, which the issuer sets. Chrome uses the earliest SCT timestamp, so a backdated leaf can pass here and fail in Chrome; such a pass carries a `distrust date from notBefore` finding.
