package certificate

import (
	"crypto/dsa" //nolint:staticcheck // only to recognise a DSA key and report it
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"
)

// ConformanceFinding is a certificate that breaks a rule clients enforce,
// independent of how the chain was served or whether it verifies here.
//
// These are kept apart from presentation and revocation for the same reason
// those two are apart: each has its own ok, so a gate written against one
// does not change meaning when another grows.
//
// The rules are hand-rolled rather than imported from zlint. zlint checks
// hundreds of Baseline Requirements clauses, most of which are a CA's problem
// and predict no client failure; y509 only reports what a client rejects.
type ConformanceFinding struct {
	// Problem is the short name, from a fixed vocabulary.
	Problem string
	// Subject is the certificate concerned.
	Subject string
	// Detail is one clause of why it matters and what to do about it.
	Detail string
}

// The fixed vocabulary for ConformanceFinding.Problem.
const (
	ProblemWeakSignature = "weak signature"
	ProblemWeakKey       = "weak key"
	ProblemNoSAN         = "no SAN"
	ProblemPrecert       = "precertificate"
	ProblemUnhandledExt  = "unhandled critical extension"
	ProblemMisencodedSAN = "mis-encoded SAN"
)

// minRSABits is the smallest RSA modulus browsers and the CA/Browser Forum
// still accept.
const minRSABits = 2048

// ConformanceFindings checks each certificate as presented.
func ConformanceFindings(certs []*x509.Certificate) []ConformanceFinding {
	var out []ConformanceFinding
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		name := displayName(cert)

		// A self-signed certificate's own signature is never checked by a
		// client: it is trusted because it is in the store, not because of how
		// it was signed. A SHA-1 self-signature on a root is harmless.
		//
		// The exemption needs the self-signature to verify, not just matching
		// names: an inspection never runs a verifier, so a SHA-1 certificate
		// that copied its subject into its issuer would otherwise pass with
		// nothing else to catch it. An MD5 self-signed root is reported, since
		// CheckSignature refuses MD5; no trust store has shipped one in a decade.
		if weakSignatureAlgorithm(cert.SignatureAlgorithm) && !isGenuinelySelfSigned(cert) {
			out = append(out, ConformanceFinding{
				Problem: ProblemWeakSignature,
				Subject: name,
				Detail: fmt.Sprintf("signed with %s, which browsers and Go have rejected since 2017 and 2022; reissue it from the CA with SHA-256",
					cert.SignatureAlgorithm),
			})
		}

		if detail := weakKey(cert.PublicKey); detail != "" {
			out = append(out, ConformanceFinding{
				Problem: ProblemWeakKey,
				Subject: name,
				Detail:  detail,
			})
		}

		for _, ext := range Extensions(cert) {
			switch {
			case ext.OID == oidCTPoison:
				// Named on its own: the fix is not "drop the extension" but
				// "serve the certificate the CA issued after logging this one".
				out = append(out, ConformanceFinding{
					Problem: ProblemPrecert,
					Subject: name,
					Detail:  "this is a CT precertificate, whose critical poison extension makes every client reject it; serve the final certificate the CA issued from it",
				})
			case ext.Unhandled:
				out = append(out, ConformanceFinding{
					Problem: ProblemUnhandledExt,
					Subject: name,
					Detail: fmt.Sprintf("%s is marked critical and Go does not process it, so Go clients reject the certificate, as does any client that does not know it; reissue it without the extension or with it non-critical",
						ext.Label()),
				})
			}
		}

		// The one rule here no client enforces: Go skips these entries. It is
		// reported because the parsers that do not skip them are the ones
		// deciding identity, and a standard parser hides them from the reader.
		for _, detail := range misencodedSANs(cert) {
			out = append(out, ConformanceFinding{
				Problem: ProblemMisencodedSAN,
				Subject: name,
				Detail:  detail,
			})
		}

		if lacksSAN(cert) {
			out = append(out, ConformanceFinding{
				Problem: ProblemNoSAN,
				Subject: name,
				Detail: fmt.Sprintf("the name %q is only in the common name, with no DNS or IP subject alternative name; Chrome and Go ignore the common name, so reissue it with the name as a DNS SAN",
					cert.Subject.CommonName),
			})
		}
	}
	return out
}

// weakKey says why clients reject a public key, or returns an empty string.
//
// CA/Browser Forum Baseline Requirements section 6.1.5 allows RSA from 2048
// bits and ECDSA on P-256, P-384 or P-521, and TLS 1.3 (RFC 8446 section
// 4.2.3) has no signature scheme for anything else here. Go still accepts P-224
// over TLS 1.2, so a chain can verify and carry this finding. P-224 is the one
// smaller curve that gets here: Go does not parse a certificate on P-192, so
// that one is listed as unparsed.
func weakKey(key any) string {
	switch pub := key.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < minRSABits {
			return fmt.Sprintf("an RSA key of %d bits, below the %d bits clients require; reissue it with a new key of at least %d bits",
				pub.N.BitLen(), minRSABits, minRSABits)
		}
	case *ecdsa.PublicKey:
		if pub.Curve == elliptic.P224() {
			return "an ECDSA key on P-224, which the CA/Browser Forum does not allow and TLS 1.3 cannot sign with; reissue it with a new key on P-256 or P-384"
		}
	case *dsa.PublicKey:
		return "a DSA key, which the CA/Browser Forum does not allow and TLS 1.3 cannot sign with; reissue it with a new ECDSA or RSA key"
	}
	return ""
}

// weakSignatureAlgorithm reports the signature algorithms clients no longer
// accept on a certificate they have to check.
func weakSignatureAlgorithm(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

// lacksSAN reports a server certificate that names its host only in the common
// name.
//
// It is limited to certificates a TLS server could present: a CA, or an
// end-entity certificate for code signing or S/MIME, has no reason to carry a
// DNS name, and flagging it would be noise.
//
// Only a DNS or IP SAN exempts it, because those are all hostname verification
// reads: an email or otherName SAN leaves the host as unmatched as no SAN at
// all. A URI SAN exempts it too, for a different reason: a SPIFFE workload
// certificate is matched on its URI, not on a host, and has no DNS name to add.
func lacksSAN(cert *x509.Certificate) bool {
	if cert.IsCA || cert.Subject.CommonName == "" {
		return false
	}
	if len(cert.DNSNames) > 0 || len(cert.IPAddresses) > 0 || len(cert.URIs) > 0 {
		return false
	}
	// An EKU Go has no name for, such as document signing, is only in
	// UnknownExtKeyUsage. The certificate still has an EKU, without serverAuth.
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

// FormatConformanceFindings renders the findings for the terminal, or an empty
// string when there are none.
func FormatConformanceFindings(findings []ConformanceFinding) string {
	if len(findings) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("Conformance:\n")
	for _, f := range findings {
		fmt.Fprintf(&sb, "  • %s: %s\n", f.Problem, f.Subject)
		fmt.Fprintf(&sb, "    %s\n", f.Detail)
	}
	return strings.TrimRight(sb.String(), "\n")
}
