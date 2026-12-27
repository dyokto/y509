# TLS certificate errors by client

Find the message your client printed, then ask y509 which cause it is. The message alone is often not enough: curl, git, Python, Go and Java print the same one for a missing intermediate and for a private CA they do not know, and the fixes are different.

```bash
y509 validate example.com:443
y509 validate example.com:443 --roots internal-ca.pem   # a private CA
```

## Works in the browser, fails in curl, Go or Java

The server sent its own certificate without the intermediate. Many browsers get the intermediate another way, so only other clients fail.

| Client | Message |
| --- | --- |
| curl, git | `SSL certificate problem: unable to get local issuer certificate` |
| OpenSSL | `Verify return code: 21 (unable to verify the first certificate)` |
| Python | `certificate verify failed: unable to get local issuer certificate` |
| Node.js | `UNABLE_TO_VERIFY_LEAF_SIGNATURE`, `unable to verify the first certificate` |
| Go | `x509: certificate signed by unknown authority` |
| Java | `PKIX path building failed: ... unable to find valid certification path to requested target` |

y509 says `missing issuer`, names the intermediate and prints the URL to fetch it from. With the certificates from the [quick start](../quickstart.md#get-the-example-chain):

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

Configure the server with the leaf followed by its intermediates, not the leaf alone. With certbot that is `fullchain.pem`, not `cert.pem`. Adding the intermediate to one client's trust store only fixes that client.

## The root is not trusted

The server sent a complete chain, but the client does not have its root. This is normal for a private CA, and for a proxy that inspects TLS.

| Client | Root not sent, as usual | Root sent too |
| --- | --- | --- |
| curl, git | `unable to get local issuer certificate` | `self signed certificate in certificate chain` |
| OpenSSL | `20 (unable to get local issuer certificate)` | `19 (self-signed certificate in certificate chain)` |
| Python | `unable to get local issuer certificate` | `self-signed certificate in certificate chain` |
| Node.js | `UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | `SELF_SIGNED_CERT_IN_CHAIN` |
| Go | `x509: certificate signed by unknown authority` | the same |
| Java | `PKIX path building failed: ... unable to find valid certification path to requested target` | the same |

y509 fails the chain without a `missing issuer` finding. That is the difference from the case above. When the server sends the root, y509 says `self-anchored` and names it. Pass the root you expect with `--roots` to check the rest of the chain. If you expect that CA, give the client its root certificate. If you do not, find out who is answering before you trust it. `y509 paths example.com:443` shows which public trust stores accept the chain.

## The certificate is self-signed

| Client | Message |
| --- | --- |
| curl, git | `SSL certificate problem: unable to get local issuer certificate` |
| OpenSSL | `Verify return code: 18 (self-signed certificate)` |
| Python | `certificate verify failed: self-signed certificate` |
| Node.js | `DEPTH_ZERO_SELF_SIGNED_CERT` |
| Go | `x509: certificate signed by unknown authority` |
| Java | `PKIX path building failed: ... unable to find valid certification path to requested target` |

y509 says `self-anchored` and names the certificate itself. It is often a server's default certificate, sent because no virtual host matched the name.

## Expired

| Client | Message |
| --- | --- |
| curl, git | `SSL certificate problem: certificate has expired` |
| OpenSSL | `Verify return code: 10 (certificate has expired)` |
| Python | `certificate verify failed: certificate has expired` |
| Node.js | `CERT_HAS_EXPIRED` |
| Go | `x509: certificate has expired or is not yet valid: current time ... is after ...` |
| Java | `PKIX path validation failed: ... validity check failed` |

`y509 inventory example.com:443` lists the expiry of every certificate the server sent, so you can see whether the leaf or an intermediate expired. If you already renewed it, the server may still be running with the old file.

## Wrong host name

| Client | Message |
| --- | --- |
| curl, git | `SSL: no alternative certificate subject name matches target host name 'example.com'` |
| OpenSSL | `Verify return code: 62 (hostname mismatch)`, only with `-verify_hostname` |
| Python | `certificate verify failed: Hostname mismatch, certificate is not valid for 'example.com'` |
| Node.js | `ERR_TLS_CERT_ALTNAME_INVALID` |
| Go | `x509: certificate is valid for www.example.com, not example.com` |
| Java | `No subject alternative DNS name matching example.com found` |

y509 prints the same line as Go. Reissue the certificate with the missing name, or check that the client connects to the right server.

## Where the messages come from

Each message was captured by connecting to a local server with that fault: curl 8.7.1 (macOS), git 2.98, OpenSSL 4.1, Python 3.15, Node.js 26, Go 1.27 and OpenJDK 27. Other versions and TLS libraries word them differently, for example `self signed` and `self-signed`.
