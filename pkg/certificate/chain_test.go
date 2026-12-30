package certificate

import (
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"
)

// hasProblem reports whether the report contains a finding of the given kind.
func hasProblem(report *ChainReport, problem ChainProblem) bool {
	for _, finding := range report.Findings {
		if finding.Problem == problem {
			return true
		}
	}
	return false
}

func problemNames(report *ChainReport) []string {
	names := make([]string, 0, len(report.Findings))
	for _, finding := range report.Findings {
		names = append(names, finding.Problem.String())
	}
	return names
}

// TestAnalyzeChain_WellFormed is the case that must stay silent: leaf then
// intermediate, with the root left to the client. This is what a correctly
// configured server sends.
func TestAnalyzeChain_WellFormed(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate})
	if !report.OK() {
		t.Errorf("a correctly served chain was flagged: %v", problemNames(report))
	}
}

// TestAnalyzeChain_MissingIntermediate is the bug worth catching: the server
// sends only the leaf, so a client that does not chase AIA cannot build a
// chain. This is the "works in Chrome, breaks in curl" case.
func TestAnalyzeChain_MissingIntermediate(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf})
	if !hasProblem(report, ProblemMissingIssuer) {
		t.Fatalf("a missing intermediate was not reported; findings: %v", problemNames(report))
	}

	for _, finding := range report.Findings {
		if finding.Problem == ProblemMissingIssuer {
			if !strings.Contains(finding.Detail, "Issuing CA") {
				t.Errorf("the finding does not name the missing issuer: %q", finding.Detail)
			}
			if !strings.Contains(finding.Detail, "right after this certificate") {
				t.Errorf("the finding does not say how to fix it: %q", finding.Detail)
			}
		}
	}
}

// TestAnalyzeChain_CrossSignedRootIsNotMissingItsIssuer is the false positive to
// avoid. A cross-signed root sits at the top of the chain with its own issuer
// absent -- and always will, because the client trusts the root itself. This is
// what google.com sends (GTS Root R1, issued by GlobalSign Root CA).
func TestAnalyzeChain_CrossSignedRootIsNotMissingItsIssuer(t *testing.T) {
	oldRoot, oldRootKey := issue(t, "Legacy Root CA", true, nil, nil)
	// A CA certificate whose issuer is the legacy root: this is the shape of a
	// cross-signed root, and its own issuer is never sent.
	crossSigned, crossSignedKey := issue(t, "Modern Root CA", true, oldRoot, oldRootKey)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, crossSigned, crossSignedKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate, crossSigned})
	if hasProblem(report, ProblemMissingIssuer) {
		t.Errorf("a cross-signed root at the top was wrongly reported as a missing issuer; findings: %v",
			problemNames(report))
	}
}

// TestAnalyzeChain_RedundantRoot covers a server shipping its own root.
func TestAnalyzeChain_RedundantRoot(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate, root})
	if !hasProblem(report, ProblemRedundantRoot) {
		t.Errorf("a self-signed root in the bundle was not reported; findings: %v", problemNames(report))
	}
	// It is redundant, not missing.
	if hasProblem(report, ProblemMissingIssuer) {
		t.Errorf("shipping the root must not also report a missing issuer; findings: %v",
			problemNames(report))
	}
}

// TestAnalyzeChain_OutOfOrder covers a server sending the intermediate first.
func TestAnalyzeChain_OutOfOrder(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{intermediate, leaf})
	if !hasProblem(report, ProblemOutOfOrder) {
		t.Errorf("a chain sent intermediate-first was not reported; findings: %v", problemNames(report))
	}
	wantFix(t, report, ProblemOutOfOrder, "send the leaf first")
}

// TestAnalyzeChain_Duplicate covers the same certificate sent twice.
func TestAnalyzeChain_Duplicate(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate, intermediate})
	if !hasProblem(report, ProblemDuplicate) {
		t.Errorf("a duplicated certificate was not reported; findings: %v", problemNames(report))
	}
	wantFix(t, report, ProblemDuplicate, "remove the repeat")
}

// TestAnalyzeChain_Unrelated covers a certificate that belongs to no chain in
// the bundle.
func TestAnalyzeChain_Unrelated(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	otherRoot, otherRootKey := issue(t, "Unrelated Root", true, nil, nil)
	stranger, _ := issue(t, "stranger.example.net", false, otherRoot, otherRootKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate, stranger})
	if !hasProblem(report, ProblemUnrelated) {
		t.Errorf("a stranger in the bundle was not reported; findings: %v", problemNames(report))
	}
	wantFix(t, report, ProblemUnrelated, "remove it from the chain")
}

// TestAnalyzeChain_SelfSignedAlone covers a single self-signed certificate: it
// is a redundant root, but nothing is missing and nothing is unrelated.
func TestAnalyzeChain_SelfSignedAlone(t *testing.T) {
	selfSigned, _ := issue(t, "self-signed.example.com", true, nil, nil)

	report := AnalyzeChain([]*x509.Certificate{selfSigned})
	if hasProblem(report, ProblemMissingIssuer) {
		t.Errorf("a self-signed certificate has no missing issuer; findings: %v", problemNames(report))
	}
	if hasProblem(report, ProblemUnrelated) {
		t.Errorf("a lone self-signed certificate is not unrelated to itself; findings: %v",
			problemNames(report))
	}
}

// TestAnalyzeChain_Empty covers the degenerate input.
func TestAnalyzeChain_Empty(t *testing.T) {
	report := AnalyzeChain(nil)
	if !report.OK() {
		t.Errorf("an empty chain should produce no findings, got %v", problemNames(report))
	}
	if FormatChainReport(report) != "" {
		t.Error("an empty chain should format to nothing")
	}
}

// TestFormatChainReport_SilentWhenClean checks that a clean chain formats to the
// empty string, so callers can print it unconditionally.
func TestFormatChainReport_SilentWhenClean(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate})
	if got := FormatChainReport(report); got != "" {
		t.Errorf("a clean chain should format to nothing, got:\n%s", got)
	}
}

// TestAnalyzeChain_CarriesSortedChain checks the report hands back the sorted
// chain, so a caller does not have to sort a second time.
func TestAnalyzeChain_CarriesSortedChain(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	// Presented backwards.
	report := AnalyzeChain([]*x509.Certificate{intermediate, leaf})

	if report.SortErr != nil {
		t.Fatalf("SortErr = %v, want nil", report.SortErr)
	}
	if len(report.Sorted) != 2 {
		t.Fatalf("Sorted holds %d certificates, want 2", len(report.Sorted))
	}
	if !report.Sorted[0].Equal(leaf) {
		t.Errorf("Sorted[0] = %q, want the leaf", report.Sorted[0].Subject.CommonName)
	}
	// The sent order is preserved untouched alongside it.
	if !report.Sent[0].Equal(intermediate) {
		t.Errorf("Sent[0] = %q, want the intermediate that was actually sent first",
			report.Sent[0].Subject.CommonName)
	}
}

// TestAnalyzeChain_DuplicateIsNotUnrelated is a regression: two copies of the
// same certificate are not each other's issuer, so unrelatedIn used to flag a
// duplicated leaf as unrelated -- twice -- on top of the duplicate finding.
func TestAnalyzeChain_DuplicateIsNotUnrelated(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, leaf})

	if !hasProblem(report, ProblemDuplicate) {
		t.Errorf("a duplicated leaf should be reported as a duplicate; findings: %v", problemNames(report))
	}
	if hasProblem(report, ProblemUnrelated) {
		t.Errorf("a duplicated leaf must not also be reported as unrelated; findings: %v", problemNames(report))
	}
}

// TestAnalyzeChain_NilEntries checks the exported entry point survives nil
// certificates in the slice rather than panicking on the first dereference.
func TestAnalyzeChain_NilEntries(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	t.Run("nil among real certs", func(t *testing.T) {
		// Dropping the nil leaves a well-formed leaf+intermediate pair, so the
		// point is simply that it is analyzed without panicking and the nil is
		// not itself mistaken for a certificate.
		report := AnalyzeChain([]*x509.Certificate{leaf, nil, intermediate})
		if !report.OK() {
			t.Errorf("the leaf+intermediate pair should analyze clean, got %v", problemNames(report))
		}
	})

	t.Run("all nil", func(t *testing.T) {
		report := AnalyzeChain([]*x509.Certificate{nil, nil})
		if !report.OK() {
			t.Errorf("a slice of only nils should produce no findings, got %v", problemNames(report))
		}
	})

	t.Run("Sent carries no nils", func(t *testing.T) {
		// A caller reading report.Sent must not meet a nil the analysis stripped.
		report := AnalyzeChain([]*x509.Certificate{leaf, nil, intermediate})
		for i, cert := range report.Sent {
			if cert == nil {
				t.Fatalf("report.Sent[%d] is nil", i)
			}
		}
		if len(report.Sent) != 2 {
			t.Errorf("report.Sent holds %d certificates, want 2", len(report.Sent))
		}
	})
}

// TestAnalyzeChain_LeafNotFlaggedUnrelated is a regression: when the
// intermediate is missing, the leaf has no neighbour in the bundle, so the old
// pairwise check reported the validation target itself as "unrelated" on top of
// the missing-issuer finding.
func TestAnalyzeChain_LeafNotFlaggedUnrelated(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	otherRoot, otherRootKey := issue(t, "Other Root", true, nil, nil)
	stranger, _ := issue(t, "stranger.net", false, otherRoot, otherRootKey)

	// The intermediate is absent, so the leaf connects to nothing.
	report := AnalyzeChain([]*x509.Certificate{leaf, stranger})

	if !hasProblem(report, ProblemMissingIssuer) {
		t.Errorf("the missing intermediate should be reported; findings: %v", problemNames(report))
	}
	for _, finding := range report.Findings {
		if finding.Problem == ProblemUnrelated && finding.Subject == "leaf.example.com" {
			t.Error("the primary leaf must never be reported as unrelated")
		}
	}
	// The stranger, on the other hand, is genuinely unrelated.
	if !hasProblem(report, ProblemUnrelated) {
		t.Errorf("the stranger should be reported as unrelated; findings: %v", problemNames(report))
	}
}

// TestAnalyzeChain_DisjointSecondChainIsUnrelated checks that a whole second
// chain -- whose members are connected to each other but not to the primary
// leaf -- is reported as unrelated. A pairwise "has any neighbour" test misses
// this, because each member has a neighbour within its own chain.
func TestAnalyzeChain_DisjointSecondChainIsUnrelated(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	otherRoot, otherRootKey := issue(t, "Other Root", true, nil, nil)
	otherIntermediate, otherIntermediateKey := issue(t, "Other CA", true, otherRoot, otherRootKey)
	otherLeaf, _ := issue(t, "other.example.net", false, otherIntermediate, otherIntermediateKey)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate, otherIntermediate, otherLeaf})

	unrelated := map[string]bool{}
	for _, finding := range report.Findings {
		if finding.Problem == ProblemUnrelated {
			unrelated[finding.Subject] = true
		}
	}
	for _, want := range []string{"Other CA", "other.example.net"} {
		if !unrelated[want] {
			t.Errorf("%q should be reported as unrelated; findings: %v", want, problemNames(report))
		}
	}
	if unrelated["leaf.example.com"] || unrelated["Issuing CA"] {
		t.Error("the primary chain must not be reported as unrelated")
	}
}

// TestAnalyzeChain_LoneSelfSignedIsNotRedundant is a regression: a single
// self-signed certificate is the leaf the server presents, not a redundant
// root, so it must produce no findings.
func TestAnalyzeChain_LoneSelfSignedIsNotRedundant(t *testing.T) {
	selfSigned, _ := issue(t, "self-signed.example.com", true, nil, nil)

	report := AnalyzeChain([]*x509.Certificate{selfSigned})
	if !report.OK() {
		t.Errorf("a lone self-signed certificate should be clean, got %v", problemNames(report))
	}
}

// TestAnalyzeChain_SelfSignedSentTwiceIsOnlyDuplicate checks that a self-signed
// certificate sent twice is a duplicate, not a redundant root: there is still
// only one distinct certificate, and it is the leaf.
func TestAnalyzeChain_SelfSignedSentTwiceIsOnlyDuplicate(t *testing.T) {
	selfSigned, _ := issue(t, "self-signed.example.com", true, nil, nil)

	report := AnalyzeChain([]*x509.Certificate{selfSigned, selfSigned})
	if !hasProblem(report, ProblemDuplicate) {
		t.Errorf("the repeat should be reported as a duplicate; findings: %v", problemNames(report))
	}
	if hasProblem(report, ProblemRedundantRoot) {
		t.Errorf("a self-signed leaf sent twice is not a redundant root; findings: %v", problemNames(report))
	}
}

// TestAnalyzeChain_CrossSignedSameSubjectTerminus checks that a decoy sharing a
// subject name with the real issuer does not derail the terminus walk. The walk
// used to key its cycle detection on the subject string, so a second
// certificate with the same subject looked like a loop and stopped it early.
func TestAnalyzeChain_CrossSignedSameSubjectTerminus(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	// A self-signed decoy that shares the root's subject name but signed nothing
	// in this chain. Keying cycle detection on the subject name would trip over
	// it. The real terminus is the intermediate, which is a CA -> no finding.
	decoy, _ := issue(t, "Root CA", true, nil, nil)

	report := AnalyzeChain([]*x509.Certificate{leaf, intermediate, decoy})
	if hasProblem(report, ProblemMissingIssuer) {
		t.Errorf("the intermediate is a CA, so no missing issuer should be reported; findings: %v",
			problemNames(report))
	}
}

// TestAnalyzeChain_SameNameIsNotSelfSigned: a leaf given its CA's name looks
// self-signed by name only. It is not a redundant root, and its issuer is
// missing when it was not sent.
func TestAnalyzeChain_SameNameIsNotSelfSigned(t *testing.T) {
	ca, caKey := issue(t, "same.example.com", true, nil, nil)
	leaf, _ := issue(t, "same.example.com", false, ca, caKey)
	stranger, _ := issue(t, "Stranger", true, nil, nil)

	alone := AnalyzeChain([]*x509.Certificate{leaf})
	if got := problemNames(alone); !slices.Equal(got, []string{"missing issuer"}) {
		t.Errorf("leaf alone: %v, want only its missing issuer", got)
	}

	masked := AnalyzeChain([]*x509.Certificate{leaf, stranger})
	if !hasProblem(masked, ProblemMissingIssuer) {
		t.Errorf("missing issuer masked by the matching names: %v", problemNames(masked))
	}
	for _, f := range masked.Findings {
		if f.Problem == ProblemRedundantRoot && f.Subject == "same.example.com" {
			t.Errorf("the leaf was called a redundant root: %+v", f)
		}
	}

	// With the CA sent, the CA is the one redundant root and nothing is missing.
	whole := AnalyzeChain([]*x509.Certificate{leaf, ca})
	if got := problemNames(whole); !slices.Equal(got, []string{"redundant root"}) {
		t.Errorf("leaf and CA: %v, want one redundant root", got)
	}
}

// TestAnalyzeChain_KeyRollover: a CA's new key certified by its old one has the
// same name as subject and issuer. It is a link in the chain, not a root.
func TestAnalyzeChain_KeyRollover(t *testing.T) {
	oldRoot, oldKey := issue(t, "Root", true, nil, nil)
	link, linkKey := issue(t, "Root", true, oldRoot, oldKey)
	leaf, _ := issue(t, "leaf.example.com", false, link, linkKey)

	for _, tt := range []struct {
		name string
		sent []*x509.Certificate
		want []string
	}{
		{"old root left to the client", []*x509.Certificate{leaf, link}, nil},
		{"old root sent", []*x509.Certificate{leaf, link, oldRoot}, []string{"redundant root"}},
		{"wrong order", []*x509.Certificate{leaf, oldRoot, link}, []string{"redundant root", "out of order"}},
	} {
		if got := problemNames(AnalyzeChain(tt.sent)); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestAnalyzeChain_UncheckableSelfSignature: a self-signature Go cannot check
// is taken at its word, so an SLH-DSA or MD5 certificate is not reported as
// missing an issuer.
func TestAnalyzeChain_UncheckableSelfSignature(t *testing.T) {
	cert, _ := issue(t, "self.example.com", false, nil, nil)

	// A signature that does verify outweighs odd key identifiers.
	odd := *cert
	odd.SubjectKeyId, odd.AuthorityKeyId = []byte{1}, []byte{2}
	if r := AnalyzeChain([]*x509.Certificate{&odd}); !r.OK() {
		t.Errorf("self-signed with differing key identifiers: %v", problemNames(r))
	}

	for _, alg := range []x509.SignatureAlgorithm{x509.UnknownSignatureAlgorithm, x509.MD5WithRSA} {
		c := *cert
		c.SignatureAlgorithm = alg
		if r := AnalyzeChain([]*x509.Certificate{&c}); !r.OK() {
			t.Errorf("%v: %v", alg, problemNames(r))
		}

		// The key identifiers say another key signed it.
		c.SubjectKeyId, c.AuthorityKeyId = []byte{1}, []byte{2}
		if r := AnalyzeChain([]*x509.Certificate{&c}); !hasProblem(r, ProblemMissingIssuer) {
			t.Errorf("%v, other signer: %v, want its missing issuer", alg, problemNames(r))
		}
	}
}

// TestSortChain_CrossSignedParent: with two certificates for the CA that signed
// the leaf, the chain follows the valid one wherever it sat, and the first of
// two valid ones. Either order was sent leaf-first.
func TestSortChain_CrossSignedParent(t *testing.T) {
	mint := func(cn string, parent *pathsCA, notAfter time.Time, like *pathsCA) *pathsCA {
		o := pathsCertOpts{cn: cn, isCA: true, notBefore: time.Now().AddDate(-2, 0, 0), notAfter: notAfter}
		if like != nil {
			o.subject, o.key = &like.cert.Subject, like.key
		}
		return pathsMint(t, o, parent)
	}
	later, earlier := time.Now().AddDate(1, 0, 0), time.Now().AddDate(0, 0, -1)
	rootA := mint("Root A", nil, later, nil)
	rootB := mint("Root B", nil, later, nil)
	valid := mint("Issuer", rootA, later, nil)
	expired := mint("", rootB, earlier, valid)
	alsoValid := mint("", rootB, later, valid)
	leaf := pathsMint(t, pathsCertOpts{cn: "leaf", notBefore: time.Now().AddDate(0, 0, -1), notAfter: later}, valid)

	for _, tt := range []struct {
		name string
		in   []*pathsCA
		want *pathsCA
	}{
		{"expired last", []*pathsCA{leaf, valid, expired}, valid},
		{"expired first", []*pathsCA{leaf, expired, valid}, valid},
		{"both valid", []*pathsCA{leaf, valid, alsoValid}, valid},
		{"both valid, swapped", []*pathsCA{leaf, alsoValid, valid}, alsoValid},
		{"only an expired one", []*pathsCA{leaf, expired}, expired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var certs []*x509.Certificate
			for _, c := range tt.in {
				certs = append(certs, c.cert)
			}
			report := AnalyzeChain(certs)
			if len(report.Sorted) != len(certs) || !report.Sorted[0].Equal(leaf.cert) || !report.Sorted[1].Equal(tt.want.cert) {
				t.Errorf("sorted chain does not go from the leaf to the expected issuer")
			}
			// The exported function does not read the clock.
			if sorted, err := SortChain(certs); err != nil || !sorted[1].Equal(certs[1]) {
				t.Errorf("SortChain should follow the first issuer sent (err %v)", err)
			}
			if hasProblem(report, ProblemOutOfOrder) {
				t.Errorf("a leaf-first chain was called out of order")
			}
		})
	}
}

// wantFix checks that every finding of the given kind says what to do about it,
// not only what is wrong.
func wantFix(t *testing.T, report *ChainReport, problem ChainProblem, fix string) {
	t.Helper()
	for _, finding := range report.Findings {
		if finding.Problem == problem && !strings.Contains(finding.Detail, fix) {
			t.Errorf("%s: detail %q does not contain the fix %q", problem, finding.Detail, fix)
		}
	}
}
