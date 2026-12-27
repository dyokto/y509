# TLS certificate errors by client

curl, git, Python, Go and Java print the same message for a missing intermediate and for an unknown private CA. y509 tells them apart.

```bash
y509 validate example.com:443
y509 validate example.com:443 --roots internal-ca.pem   # a private CA
```

## Works in the browser, fails in curl, Go or Java

The server did not send the intermediate.

| Client | Message |
| --- | --- |
| curl, git | `SSL certificate problem: unable to get local issuer certificate` |
| OpenSSL | `Verify return code: 21 (unable to verify the first certificate)` |
| Python | `certificate verify failed: unable to get local issuer certificate` |
| Node.js | `UNABLE_TO_VERIFY_LEAF_SIGNATURE`, `unable to verify the first certificate` |
| Go | `x509: certificate signed by unknown authority` |
| Java | `PKIX path building failed: ... unable to find valid certification path to requested target` |

y509 reports `missing issuer`. With the certificates from the [quick start](../quickstart.md#get-the-example-chain):

<!-- test: exit=1 -->
```console
$ y509 validate testdata/quickstart/leaf-only.pem --roots testdata/quickstart/root.pem
❌ Certificate chain is broken.

x509: certificate signed by unknown authority

Chain as presented:
  • missing issuer: www.example.test
...
    fetch from: http://ca.example.test/intermediate.cer
certificate chain is broken
```

Send the leaf followed by its intermediates. With certbot that is `fullchain.pem`, not `cert.pem`.

## The root is not trusted

The chain is complete, but the client does not have its root: a private CA, or a proxy that inspects TLS.

| Client | Root not sent, as usual | Root sent too |
| --- | --- | --- |
| curl, git | `unable to get local issuer certificate` | `self signed certificate in certificate chain` |
| OpenSSL | `20 (unable to get local issuer certificate)` | `19 (self-signed certificate in certificate chain)` |
| Python | `unable to get local issuer certificate` | `self-signed certificate in certificate chain` |
| Node.js | `UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | `SELF_SIGNED_CERT_IN_CHAIN` |
| Go | `x509: certificate signed by unknown authority` | the same |
| Java | `PKIX path building failed: ... unable to find valid certification path to requested target` | the same |

y509 fails the chain with no `missing issuer`, or reports `self-anchored` if the server sent the root. Pass a private CA with `--roots`.

## The certificate is self-signed

| Client | Message |
| --- | --- |
| curl, git | `SSL certificate problem: unable to get local issuer certificate` |
| OpenSSL | `Verify return code: 18 (self-signed certificate)` |
| Python | `certificate verify failed: self-signed certificate` |
| Node.js | `DEPTH_ZERO_SELF_SIGNED_CERT` |
| Go | `x509: certificate signed by unknown authority` |
| Java | `PKIX path building failed: ... unable to find valid certification path to requested target` |

y509 reports `self-anchored` and names the certificate itself. Often it is the server's default certificate.

## Expired

| Client | Message |
| --- | --- |
| curl, git | `SSL certificate problem: certificate has expired` |
| OpenSSL | `Verify return code: 10 (certificate has expired)` |
| Python | `certificate verify failed: certificate has expired` |
| Node.js | `CERT_HAS_EXPIRED` |
| Go | `x509: certificate has expired or is not yet valid: current time ... is after ...` |
| Java | `PKIX path validation failed: ... validity check failed` |

`y509 inventory example.com:443` lists the expiry of every certificate the server sent.

## Wrong host name

| Client | Message |
| --- | --- |
| curl, git | `SSL: no alternative certificate subject name matches target host name 'example.com'` |
| OpenSSL | `Verify return code: 62 (hostname mismatch)`, only with `-verify_hostname` |
| Python | `certificate verify failed: Hostname mismatch, certificate is not valid for 'example.com'` |
| Node.js | `ERR_TLS_CERT_ALTNAME_INVALID` |
| Go | `x509: certificate is valid for www.example.com, not example.com` |
| Java | `No subject alternative DNS name matching example.com found` |

y509 prints the same line as Go.

## Versions

The messages are from curl 8.7.1 (macOS), git 2.98, OpenSSL 4.1, Python 3.15, Node.js 26, Go 1.27 and OpenJDK 27. Other versions may word them differently.
