package certificate

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ChainProblem is something wrong with how a chain was presented, as opposed to
// something wrong with the certificates themselves.
type ChainProblem int

const (
	// ProblemMissingIssuer means a certificate's issuer was not supplied and the
	// certificate is not self-signed. A TLS client that does not chase the AIA
	// URL -- which is to say Go, curl and Java, though not the browsers -- will
	// fail to build a chain. This is the classic "works in Chrome, breaks in
	// curl" bug.
	ProblemMissingIssuer ChainProblem = iota
	// ProblemRedundantRoot means the sender included a self-signed root. Clients
	// ignore it: they trust their own copy or none at all. It is harmless but
	// wastes a round trip's worth of bytes on every handshake.
	ProblemRedundantRoot
	// ProblemOutOfOrder means the certificates were not sent leaf-first, which
	// RFC 8446 asks for. Most clients cope; some embedded stacks do not.
	ProblemOutOfOrder
	// ProblemDuplicate means the same certificate was sent more than once.
	ProblemDuplicate
	// ProblemUnrelated means a certificate belongs to no chain in the bundle.
	ProblemUnrelated
)

// String names the problem.
func (p ChainProblem) String() string {
	switch p {
	case ProblemMissingIssuer:
		return "missing issuer"
	case ProblemRedundantRoot:
		return "redundant root"
	case ProblemOutOfOrder:
		return "out of order"
	case ProblemDuplicate:
		return "duplicate"
	case ProblemUnrelated:
		return "unrelated"
	default:
		return "unknown"
	}
}

// ChainFinding is one problem, tied to the certificate it concerns.
type ChainFinding struct {
	// Problem is what is wrong.
	Problem ChainProblem
	// Subject is the common name of the certificate concerned.
	Subject string
	// Detail explains the finding in a sentence.
	Detail string
	// FetchURLs are the AIA CA-Issuers URLs that would supply a missing issuer.
	// Only set for ProblemMissingIssuer.
	FetchURLs []string
}

// ChainReport compares the chain as it was presented against the chain as it
// should have been.
//
// This is the question openssl explicitly declines to answer: its own docs note
// that s_client -showcerts "displays the server certificate list as sent by the
// server ... it is not a verified chain".
type ChainReport struct {
	// Sent is the chain in the order it was presented.
	Sent []*x509.Certificate
	// Sorted is the chain rebuilt leaf-first. Through a cross-signed CA it
	// follows a certificate that is valid now, if one was sent.
	Sorted []*x509.Certificate
	// SortErr is whatever sorting made of the input. It is carried here so a
	// caller that needs the sorted chain does not have to sort it a second time.
	SortErr error
	// Findings are the problems with how it was presented, in the order they
	// were discovered.
	Findings []ChainFinding
}

// OK reports whether the chain was presented correctly.
func (r *ChainReport) OK() bool { return len(r.Findings) == 0 }

// AnalyzeChain compares the chain as presented against the chain as it should
// have been sent, and reports the difference.
//
// certs must be in the order they were presented -- the order a server sent
// them, or the order they appear in a file. Sorting them first destroys the
// very information this looks at.
//
// The analysis is deliberately structural: it looks only at the certificates
// that were sent, and never asks a verifier whether the chain builds.
//
// That is not squeamishness. On macOS, Go's verification delegates to the
// platform, which chases the AIA URL and fetches a missing intermediate off the
// network -- so the very bug this is meant to catch verifies clean. Asking
// "did it verify?" would make the check quietly useless on the platform most
// people run it from. Asking "what did you send me?" cannot be fooled.
func AnalyzeChain(certs []*x509.Certificate) *ChainReport {
	// This is exported, so it does not get to assume a clean slice. Drop nil
	// entries before anything, including Sent, holds a reference: everything
	// below -- and every caller reading report.Sent -- dereferences a
	// certificate.
	if slices.Contains(certs, nil) {
		compact := make([]*x509.Certificate, 0, len(certs))
		for _, cert := range certs {
			if cert != nil {
				compact = append(compact, cert)
			}
		}
		certs = compact
	}

	report := &ChainReport{Sent: certs}
	if len(certs) == 0 {
		return report
	}

	now := time.Now()
	sorted, sortErr := sortChain(certs, func(c *x509.Certificate) bool { return withinValidity(c, now) })
	report.Sorted = sorted
	report.SortErr = sortErr

	distinct := countDistinct(certs)

	seen := make(map[string]bool, len(certs))
	for _, cert := range certs {
		fingerprint := FormatFingerprint(cert)
		if seen[fingerprint] {
			report.Findings = append(report.Findings, ChainFinding{
				Problem: ProblemDuplicate,
				Subject: displayName(cert),
				Detail: "sent more than once; clients skip the copy, so it only adds bytes " +
					"to every handshake; remove the repeat from the chain the server sends",
			})
			continue
		}
		seen[fingerprint] = true

		// A self-signed certificate is only a redundant root when it sits on top
		// of a chain. On its own it is the leaf -- a self-signed server
		// certificate the client has to receive to connect -- and flagging it
		// would be a false positive.
		if IsSelfSigned(cert) && distinct > 1 {
			detail := "a self-signed root was included; clients ignore it and " +
				"trust their own copy, so it only adds bytes to every handshake"
			if selfSignatureBroken(cert) {
				detail = "a self-signed root was included and its own signature does not verify, " +
					"so this copy is damaged or forged; remove it from the chain the server sends"
			}
			report.Findings = append(report.Findings, ChainFinding{
				Problem: ProblemRedundantRoot,
				Subject: displayName(cert),
				Detail:  detail,
			})
		}
	}

	// A chain has to terminate at a CA. Whoever is at the top is the last
	// certificate the sender supplied, and the client is expected to take over
	// from there using its own trust store.
	//
	// If that terminus is not a CA, the sender stopped too early: it never sent
	// the intermediate that signed the leaf. This is the "works in Chrome,
	// breaks in curl" bug -- browsers chase the AIA URL and paper over it, but
	// curl, Go and Java do not.
	//
	// If the terminus *is* a CA whose issuer was not sent, that is the normal,
	// correct shape: the client supplies the root. A cross-signed root like
	// GTS Root R1 lands here, and must not be flagged.
	if terminus := chainTerminus(sorted); terminus != nil && !terminus.IsCA {
		finding := ChainFinding{
			Problem:   ProblemMissingIssuer,
			Subject:   displayName(terminus),
			FetchURLs: terminus.IssuingCertificateURL,
			Detail: fmt.Sprintf("the chain stops at a certificate that is not a CA; "+
				"its issuer %q was never sent, so a client that does not chase AIA "+
				"(curl, Go, Java) cannot build a chain",
				nameOrUnknown(terminus.Issuer.CommonName)),
		}
		if len(finding.FetchURLs) == 0 {
			finding.Detail += ", and it carries no AIA URL to fetch it from; " +
				"get the intermediate from the CA and send it right after this certificate"
		} else {
			finding.Detail += "; fetch the intermediate from the AIA URL and send it " +
				"right after this certificate"
		}
		report.Findings = append(report.Findings, finding)
	}

	// A certificate nobody issued and which issued nobody is just baggage.
	for _, cert := range unrelatedIn(certs) {
		report.Findings = append(report.Findings, ChainFinding{
			Problem: ProblemUnrelated,
			Subject: displayName(cert),
			Detail: "belongs to no chain in this bundle; clients skip it, so it only adds " +
				"bytes to every handshake; remove it from the chain the server sends",
		})
	}

	// Only meaningful when the chain sorted cleanly. Otherwise `sorted` may not
	// hold the same certificates, and the comparison would report an ordering
	// problem that is really a sorting failure.
	//
	// Sorted is one leaf-first order. Through a cross-signed CA there are
	// others, such as an expired certificate for it ahead of the valid one.
	if sortErr == nil && (!sameOrder(certs, sorted) || issuerAhead(certs)) && !leafFirst(certs) {
		report.Findings = append(report.Findings, ChainFinding{
			Problem: ProblemOutOfOrder,
			Subject: displayName(certs[0]),
			Detail: "the certificates were not sent leaf-first; RFC 8446 asks for " +
				"leaf-first order and some embedded TLS stacks require it; send the leaf " +
				"first, then each certificate's issuer in turn",
		})
	}

	return report
}

// chainTerminus walks up from the leaf and returns the last certificate the
// sender supplied for that chain -- the one whose issuer is absent. It returns
// nil when the chain is empty or loops.
func chainTerminus(sorted []*x509.Certificate) *x509.Certificate {
	if len(sorted) == 0 {
		return nil
	}

	// Index by subject as a list, not a single entry: a cross-signed CA appears
	// twice under the same subject name, and last-writer-wins would drop one.
	bySubject := make(map[string][]*x509.Certificate, len(sorted))
	for _, cert := range sorted {
		subject := cert.Subject.String()
		bySubject[subject] = append(bySubject[subject], cert)
	}

	current := sorted[0]
	// Track visits by fingerprint, not subject name. Keying on the name would
	// see two distinct certificates that share a subject as a cycle and give up
	// early, masking a missing issuer further up.
	visited := make(map[string]bool, len(sorted))
	for {
		fingerprint := FormatFingerprint(current)
		if visited[fingerprint] {
			return nil // genuinely cyclic
		}
		visited[fingerprint] = true

		if IsSelfSigned(current) {
			// Self-signed: the chain ends here, and it is already reported as a
			// redundant root.
			return nil
		}

		parent := findIssuer(current, bySubject[current.Issuer.String()])
		if parent == nil {
			return current
		}
		current = parent
	}
}

// IsSelfSigned reports a certificate that is, or claims to be, signed by its
// own key. Matching names are not enough: a leaf given its CA's name was still
// issued by that CA, and has to be followed to it.
//
// When the signature does not settle it, the key identifiers do, if both are
// there. Without them, a signature Go cannot check (SLH-DSA, MD5, RSA under
// 1024 bits) gets the benefit of the doubt, or every such root would be taken
// for a certificate with a missing issuer. A signature Go can check and that
// fails does not: a CA's new key certified by its old one under the same name
// looks just like that, and is a normal thing to send.
//
// So true is not proof of a valid self-signature, and says nothing about trust.
func IsSelfSigned(cert *x509.Certificate) bool {
	if cert.Issuer.String() != cert.Subject.String() {
		return false
	}
	err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
	if err == nil {
		return true
	}
	if len(cert.AuthorityKeyId) > 0 && len(cert.SubjectKeyId) > 0 {
		return bytes.Equal(cert.AuthorityKeyId, cert.SubjectKeyId)
	}
	return uncheckable(cert, err)
}

// selfSignatureBroken reports a certificate that claims its own key signed it,
// with a signature that says otherwise.
func selfSignatureBroken(cert *x509.Certificate) bool {
	if !IsSelfSigned(cert) {
		return false
	}
	err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
	return err != nil && !uncheckable(cert, err)
}

// uncheckable reports whether err from checking a signature against signer's
// key means Go refused to check it, rather than that it is wrong.
func uncheckable(signer *x509.Certificate, err error) bool {
	if err == nil {
		return false
	}
	// The signer may not issue certificates, whatever its key.
	var constraint x509.ConstraintViolationError
	if errors.As(err, &constraint) {
		return false
	}
	// crypto/rsa refuses keys this small, before looking at the signature, with
	// an error it does not export.
	if pub, ok := signer.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 1024 {
		return true
	}
	var insecure x509.InsecureAlgorithmError
	return errors.Is(err, x509.ErrUnsupportedAlgorithm) || errors.As(err, &insecure)
}

// findIssuer picks, from the certificates whose subject matches the child's
// issuer name, the one that actually signed the child. Name matching alone
// would follow the wrong link through a cross-signed CA; the signature is the
// real relationship. It falls back to the first name match so a bundle whose
// signatures do not verify still terminates rather than looping.
//
// A certificate with matching names is among its own candidates, and it did not
// issue itself. Nor did another leaf of the same name.
func findIssuer(child *x509.Certificate, candidates []*x509.Certificate) *x509.Certificate {
	candidates = slices.DeleteFunc(slices.Clone(candidates), func(c *x509.Certificate) bool {
		return c.Equal(child) || (c.BasicConstraintsValid && !c.IsCA)
	})
	if len(candidates) == 0 {
		return nil
	}
	for _, candidate := range candidates {
		if child.CheckSignatureFrom(candidate) == nil {
			return candidate
		}
	}
	return candidates[0]
}

// countDistinct counts the certificates with distinct fingerprints.
func countDistinct(certs []*x509.Certificate) int {
	seen := make(map[string]bool, len(certs))
	for _, cert := range certs {
		seen[FormatFingerprint(cert)] = true
	}
	return len(seen)
}

// unrelatedIn returns the certificates that do not belong to the chain the
// primary leaf (the first certificate presented) sits in.
//
// It works by reachability rather than a pairwise "has any neighbour" test.
// Anything reachable from the leaf by issuer/subject links -- in either
// direction -- is part of its chain; everything else is baggage. Two things
// fall out of that:
//
//   - The leaf is the starting point, so it is always reachable and can never
//     be reported as unrelated -- even when its own issuer was not sent, which
//     is a missing-issuer finding, not an unrelated one.
//   - A second, disjoint chain is unrelated as a whole, even though its own
//     members are connected to each other. A pairwise test misses that.
//
// Duplicates are collapsed first: two copies of a certificate are not each
// other's issuer, and a duplicated leaf is already reported as a duplicate.
func unrelatedIn(certs []*x509.Certificate) []*x509.Certificate {
	unique := make([]*x509.Certificate, 0, len(certs))
	seen := make(map[string]bool, len(certs))
	for _, cert := range certs {
		fingerprint := FormatFingerprint(cert)
		if seen[fingerprint] {
			continue
		}
		seen[fingerprint] = true
		unique = append(unique, cert)
	}

	if len(unique) < 2 {
		return nil
	}

	reachable := reachableFrom(unique[0], unique)

	var unrelated []*x509.Certificate
	for _, cert := range unique {
		if !reachable[FormatFingerprint(cert)] {
			unrelated = append(unrelated, cert)
		}
	}
	return unrelated
}

// reachableFrom returns the fingerprints of every certificate reachable from
// start by issuer/subject links, in either direction. start itself is always
// included.
func reachableFrom(start *x509.Certificate, certs []*x509.Certificate) map[string]bool {
	reached := map[string]bool{FormatFingerprint(start): true}
	queue := []*x509.Certificate{start}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		for _, other := range certs {
			fingerprint := FormatFingerprint(other)
			if reached[fingerprint] {
				continue
			}
			if current.Issuer.String() == other.Subject.String() ||
				other.Issuer.String() == current.Subject.String() {
				reached[fingerprint] = true
				queue = append(queue, other)
			}
		}
	}

	return reached
}

// leafFirst reports whether every certificate after the first issued one sent
// before it. That holds for any leaf-first order through a cross-signed CA,
// whichever of its certificates comes first.
func leafFirst(certs []*x509.Certificate) bool {
	for i := 1; i < len(certs); i++ {
		if !issuedAny(certs[i], certs[:i]) {
			return false
		}
	}
	return true
}

// issuerAhead reports a certificate sent before a cross-sign it issued for a CA
// that signed something earlier still, having issued nothing earlier itself.
// Sorting cannot show this: a cross-sign it did not follow keeps the place it
// was sent in.
func issuerAhead(certs []*x509.Certificate) bool {
	for i := 1; i < len(certs); i++ {
		before, after := certs[:i], certs[i+1:]
		if !issuedAny(certs[i], before) && slices.ContainsFunc(after, func(c *x509.Certificate) bool {
			return issuedAny(certs[i], []*x509.Certificate{c}) && issuedAny(c, before)
		}) {
			return true
		}
	}
	return false
}

// issuedAny reports whether issuer signed any of certs other than itself.
func issuedAny(issuer *x509.Certificate, certs []*x509.Certificate) bool {
	return slices.ContainsFunc(certs, func(c *x509.Certificate) bool {
		return !c.Equal(issuer) && c.Issuer.String() == issuer.Subject.String() && c.CheckSignatureFrom(issuer) == nil
	})
}

// sameOrder reports whether two chains hold the same certificates in the same
// order.
func sameOrder(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

// displayName is the certificate's common name, or its serial if it has none.
func displayName(cert *x509.Certificate) string {
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	return "serial " + cert.SerialNumber.String()
}

// nameOrUnknown guards against a blank common name in a message.
func nameOrUnknown(name string) string {
	if name == "" {
		return "(no common name)"
	}
	return name
}

// FormatChainReport renders the report for the terminal. It returns an empty
// string when the chain was presented correctly, so a caller can print it
// unconditionally.
func FormatChainReport(report *ChainReport) string {
	if report == nil || report.OK() {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("Chain as presented:\n")

	for _, finding := range report.Findings {
		fmt.Fprintf(&sb, "  • %s: %s\n", finding.Problem, finding.Subject)
		fmt.Fprintf(&sb, "    %s\n", finding.Detail)
		for _, url := range finding.FetchURLs {
			fmt.Fprintf(&sb, "    fetch from: %s\n", url)
		}
	}

	return strings.TrimRight(sb.String(), "\n")
}
