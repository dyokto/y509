package certificate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// pathsNow is the verification time every synthetic fixture is built around.
var pathsNow = time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

type pathsCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

type pathsCertOpts struct {
	cn                  string
	isCA                bool
	notBefore, notAfter time.Time
	eku                 []x509.ExtKeyUsage
	dns                 []string
	permittedDNS        []string
	aia                 []string
	// key reuses an existing key, which is what a cross-sign is: the same
	// subject and key, signed by a different issuer.
	key crypto.Signer
	// subject overrides the name built from cn.
	subject *pkix.Name
}

// pathsMint issues a certificate. A nil parent self-signs.
func pathsMint(t *testing.T, o pathsCertOpts, parent *pathsCA) *pathsCA {
	t.Helper()
	key := o.key
	if key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = k
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: o.cn, Organization: []string{"y509 paths test"}}
	if o.subject != nil {
		subject = *o.subject
	}
	if o.notBefore.IsZero() {
		o.notBefore = pathsNow.AddDate(-1, 0, 0)
	}
	if o.notAfter.IsZero() {
		o.notAfter = pathsNow.AddDate(5, 0, 0)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             o.notBefore,
		NotAfter:              o.notAfter,
		BasicConstraintsValid: true,
		IsCA:                  o.isCA,
		ExtKeyUsage:           o.eku,
		DNSNames:              o.dns,
		PermittedDNSDomains:   o.permittedDNS,
		IssuingCertificateURL: o.aia,
	}
	if o.isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	parentCert, parentKey := tmpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pathsCA{cert: cert, key: key}
}

// genY reproduces the 2026 Let's Encrypt rollout in miniature: an old root
// every store has, a new root only new stores have, the new root cross-signed
// by the old one, an intermediate under the new root and a leaf under that.
type genY struct {
	oldRoot, newRoot, cross, inter, leaf *pathsCA
}

func newGenY(t *testing.T) genY {
	t.Helper()
	var g genY
	g.oldRoot = pathsMint(t, pathsCertOpts{cn: "Old Root X1", isCA: true, notAfter: pathsNow.AddDate(10, 0, 0)}, nil)
	g.newRoot = pathsMint(t, pathsCertOpts{cn: "New Root YR", isCA: true, notAfter: pathsNow.AddDate(20, 0, 0)}, nil)
	newName := g.newRoot.cert.Subject
	g.cross = pathsMint(t, pathsCertOpts{
		isCA: true, subject: &newName, key: g.newRoot.key,
		notBefore: pathsNow.AddDate(0, -6, 0), notAfter: pathsNow.AddDate(6, 0, 0),
	}, g.oldRoot)
	g.inter = pathsMint(t, pathsCertOpts{cn: "YR2", isCA: true, aia: []string{"http://yr.example.test/"}}, g.newRoot)
	g.leaf = pathsMint(t, pathsCertOpts{
		cn: "example.test", dns: []string{"example.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: pathsNow.AddDate(0, 0, -10), notAfter: pathsNow.AddDate(0, 0, 80),
		aia: []string{"http://yr2.example.test/"},
	}, g.inter)
	return g
}

func (g genY) stores() []PathStore {
	return []PathStore{
		{ID: "old", Roots: []*x509.Certificate{g.oldRoot.cert}},
		{ID: "new", Roots: []*x509.Certificate{g.newRoot.cert}},
	}
}

func (g genY) opts(bundled ...*x509.Certificate) PathsOptions {
	return PathsOptions{
		Stores:        g.stores(),
		Intermediates: bundled,
		KnownRoots:    []*x509.Certificate{g.oldRoot.cert, g.newRoot.cert},
		CurrentTime:   pathsNow,
	}
}

func analyze(t *testing.T, sent []*x509.Certificate, opts PathsOptions) *PathsReport {
	t.Helper()
	r, err := AnalyzePaths(sent, opts)
	if err != nil {
		t.Fatalf("AnalyzePaths: %v", err)
	}
	return r
}

func result(t *testing.T, r *PathsReport, id string) StoreResult {
	t.Helper()
	for _, res := range r.Results {
		if res.Store.ID == id {
			return res
		}
	}
	t.Fatalf("no result for store %s", id)
	return StoreResult{}
}

func reasons(res StoreResult) []PathReason {
	var out []PathReason
	for _, f := range res.Findings {
		out = append(out, f.Reason)
	}
	return out
}

func wantVerdict(t *testing.T, res StoreResult, verdict PathVerdict, want ...PathReason) {
	t.Helper()
	if res.Verdict != verdict {
		t.Errorf("store %s: verdict %s, want %s (findings %+v)", res.Store.ID, res.Verdict, verdict, res.Findings)
	}
	got := reasons(res)
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("store %s: reasons %v, want %s among them", res.Store.ID, got, w)
		}
	}
	if len(want) == 0 && len(got) > 0 {
		t.Errorf("store %s: unexpected findings %+v", res.Store.ID, res.Findings)
	}
}

func TestPathsShortChainNewRootAbsentFromOldStore(t *testing.T) {
	g := newGenY(t)
	sent := []*x509.Certificate{g.leaf.cert, g.inter.cert}

	// Nothing bundled: the old store has no way to the new root.
	r := analyze(t, sent, g.opts())
	wantVerdict(t, result(t, r, "new"), PathValidates)
	old := result(t, r, "old")
	wantVerdict(t, old, PathFails, ReasonRootAbsent)
	if !strings.Contains(old.Findings[0].Detail, "New Root YR") {
		t.Errorf("root absent should name the root: %q", old.Findings[0].Detail)
	}

	// With the cross-sign bundled, the old store gets there, but only for a
	// client that fetches or preloads it.
	r = analyze(t, sent, g.opts(g.cross.cert))
	old = result(t, r, "old")
	wantVerdict(t, old, PathNeedsIntermediate, ReasonMissingIntermediate)
	if len(old.Paths) == 0 || !old.Paths[0].UsesBundled {
		t.Fatalf("old store path should use the bundled cross-sign: %+v", old.Paths)
	}
	if got := PathCertSource(old.Paths[0], 2); got != "bundled" {
		t.Errorf("cross-sign source %q, want bundled", got)
	}
	if !strings.Contains(old.Findings[0].Detail, "cross-sign") {
		t.Errorf("missing intermediate should call the cross-sign one: %q", old.Findings[0].Detail)
	}
}

func TestPathsLongChainValidatesEverywhere(t *testing.T) {
	g := newGenY(t)
	sent := []*x509.Certificate{g.leaf.cert, g.inter.cert, g.cross.cert}
	r := analyze(t, sent, g.opts(g.cross.cert))
	wantVerdict(t, result(t, r, "old"), PathValidates)
	wantVerdict(t, result(t, r, "new"), PathValidates)
	old := result(t, r, "old")
	if n := len(old.Paths[0].Certs); n != 4 {
		t.Errorf("old store path has %d certificates, want leaf, inter, cross-sign, root", n)
	}
	if old.Paths[0].UsesBundled {
		t.Error("a path built from what was sent must not be marked as using a bundled certificate")
	}
}

func TestPathsCrossSignNotYetValid(t *testing.T) {
	g := newGenY(t)
	sent := []*x509.Certificate{g.leaf.cert, g.inter.cert, g.cross.cert}
	opts := g.opts()
	// Before the cross-sign's notBefore, as with ISRG's 2026-05-13
	// cross-signs, but inside the leaf's validity.
	early := pathsMint(t, pathsCertOpts{
		isCA: true, subject: &g.newRoot.cert.Subject, key: g.newRoot.key,
		notBefore: pathsNow.AddDate(0, 0, 5), notAfter: pathsNow.AddDate(6, 0, 0),
	}, g.oldRoot)
	sent[2] = early.cert
	opts.CurrentTime = pathsNow
	r := analyze(t, sent, opts)
	old := result(t, r, "old")
	wantVerdict(t, old, PathFails, ReasonRootAbsent, ReasonCAOutsideValidity)
	for _, f := range old.Findings {
		if f.Reason == ReasonCAOutsideValidity && !strings.Contains(f.Detail, "not yet valid") {
			t.Errorf("detail should say not yet valid: %q", f.Detail)
		}
	}
	// The new store has the new root, so the served cross-sign is noise to
	// it, and is reported as such.
	wantVerdict(t, result(t, r, "new"), PathValidates, ReasonServedInvalid)
}

func TestPathsExpiredCrossSignOnlyPath(t *testing.T) {
	g := newGenY(t)
	expired := pathsMint(t, pathsCertOpts{
		isCA: true, subject: &g.newRoot.cert.Subject, key: g.newRoot.key,
		notBefore: pathsNow.AddDate(-3, 0, 0), notAfter: pathsNow.AddDate(0, 0, -5),
	}, g.oldRoot)
	// A leaf old enough to overlap the cross-sign's validity.
	leaf := pathsMint(t, pathsCertOpts{
		cn: "example.test", dns: []string{"example.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: pathsNow.AddDate(0, 0, -60), notAfter: pathsNow.AddDate(0, 0, 30),
	}, g.inter)
	opts := g.opts()
	opts.Stores = opts.Stores[:1]          // only the old store
	opts.KnownRoots = opts.Stores[0].Roots // and it does not know the new root
	r := analyze(t, []*x509.Certificate{leaf.cert, g.inter.cert, expired.cert}, opts)
	old := result(t, r, "old")
	wantVerdict(t, old, PathFails, ReasonCAOutsideValidity)
	if !strings.Contains(old.Findings[0].Detail, "expired") {
		t.Errorf("detail should say expired: %q", old.Findings[0].Detail)
	}
}

func TestPathsUnrelatedStoreFails(t *testing.T) {
	g := newGenY(t)
	other := pathsMint(t, pathsCertOpts{cn: "Unrelated Root", isCA: true}, nil)
	opts := g.opts()
	opts.Stores = []PathStore{{ID: "other", Roots: []*x509.Certificate{other.cert}}}
	r := analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert}, opts)
	wantVerdict(t, result(t, r, "other"), PathFails, ReasonRootAbsent)
}

// TestPathsSelfAnchoredInputFails: a root sent in the input is never an
// anchor. With leaf, intermediate and root all sent and a store that has some
// other root, the store fails and names the sent root as absent, rather than
// passing on a chain anchored in its own input.
func TestPathsSelfAnchoredInputFails(t *testing.T) {
	g := newGenY(t)
	unrelated := pathsMint(t, pathsCertOpts{cn: "Unrelated Root", isCA: true}, nil)
	r := analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert, g.newRoot.cert}, PathsOptions{
		Stores:      []PathStore{{ID: "unrelated", Roots: []*x509.Certificate{unrelated.cert}}},
		CurrentTime: pathsNow,
	})
	res := result(t, r, "unrelated")
	wantVerdict(t, res, PathFails, ReasonRootAbsent)
	if len(res.Findings) == 0 || res.Findings[0].Subject != "New Root YR" {
		t.Errorf("findings %+v, want the sent root named as absent", res.Findings)
	}
}

func TestPathsUnknownIssuer(t *testing.T) {
	g := newGenY(t)
	opts := g.opts()
	opts.KnownRoots = nil
	opts.Stores = []PathStore{{ID: "old", Roots: []*x509.Certificate{g.oldRoot.cert}}}
	// The intermediate was not sent and nobody bundles it.
	r := analyze(t, []*x509.Certificate{g.leaf.cert}, opts)
	res := result(t, r, "old")
	wantVerdict(t, res, PathFails, ReasonUnknownIssuer)
	if !slices.Contains(res.Findings[0].FetchURLs, "http://yr2.example.test/") {
		t.Errorf("unknown issuer should carry the leaf's AIA URL: %+v", res.Findings[0])
	}
}

func TestPathsEKUMismatch(t *testing.T) {
	g := newGenY(t)
	clientOnly := pathsMint(t, pathsCertOpts{
		cn: "client.test", dns: []string{"client.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: pathsNow.AddDate(0, 0, -10), notAfter: pathsNow.AddDate(0, 0, 80),
	}, g.inter)
	r := analyze(t, []*x509.Certificate{clientOnly.cert, g.inter.cert}, g.opts())
	res := result(t, r, "new")
	wantVerdict(t, res, PathFails, ReasonEKU)
	if !strings.Contains(res.Findings[0].Detail, "clientAuth") {
		t.Errorf("EKU detail should list the leaf's usages: %q", res.Findings[0].Detail)
	}
}

func TestPathsNameConstraints(t *testing.T) {
	g := newGenY(t)
	constrained := pathsMint(t, pathsCertOpts{cn: "Constrained", isCA: true, permittedDNS: []string{"allowed.test"}}, g.newRoot)
	leaf := pathsMint(t, pathsCertOpts{
		cn: "example.test", dns: []string{"example.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: pathsNow.AddDate(0, 0, -10), notAfter: pathsNow.AddDate(0, 0, 80),
	}, constrained)
	r := analyze(t, []*x509.Certificate{leaf.cert, constrained.cert}, g.opts())
	wantVerdict(t, result(t, r, "new"), PathFails, ReasonNameConstraints)
}

func TestPathsHostnameMismatch(t *testing.T) {
	g := newGenY(t)
	opts := g.opts()
	opts.DNSName = "other.test"
	r := analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert}, opts)
	wantVerdict(t, result(t, r, "new"), PathFails, ReasonHostname)

	opts.DNSName = "example.test"
	r = analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert}, opts)
	wantVerdict(t, result(t, r, "new"), PathValidates)
}

func TestPathsExpiredLeaf(t *testing.T) {
	g := newGenY(t)
	opts := g.opts()
	opts.CurrentTime = pathsNow.AddDate(1, 0, 0)
	r := analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert}, opts)
	for _, id := range []string{"old", "new"} {
		wantVerdict(t, result(t, r, id), PathFails, ReasonExpired)
	}
}

func TestPathsRootNotTrustedForServerAuth(t *testing.T) {
	g := newGenY(t)
	opts := g.opts()
	opts.KnownRoots = nil
	opts.Stores = []PathStore{{
		ID:            "email-only",
		Roots:         []*x509.Certificate{g.oldRoot.cert},
		NotServerAuth: []*x509.Certificate{g.newRoot.cert},
	}}
	r := analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert}, opts)
	wantVerdict(t, result(t, r, "email-only"), PathFails, ReasonRootNotForServerAuth)
}

func TestPathsRootDistrustedAfter(t *testing.T) {
	g := newGenY(t)
	opts := g.opts()
	opts.Stores = []PathStore{
		{
			ID:            "distrusting",
			Roots:         []*x509.Certificate{g.newRoot.cert},
			DistrustAfter: map[string]time.Time{sha256Hex(g.newRoot.cert): pathsNow.AddDate(0, -1, 0)},
		},
		{
			ID:            "still-trusting",
			Roots:         []*x509.Certificate{g.newRoot.cert},
			DistrustAfter: map[string]time.Time{sha256Hex(g.newRoot.cert): pathsNow.AddDate(0, 1, 0)},
		},
	}
	r := analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert}, opts)
	wantVerdict(t, result(t, r, "distrusting"), PathFails, ReasonRootDistrusted)
	wantVerdict(t, result(t, r, "still-trusting"), PathValidates, ReasonDistrustDateApprox)
}

// TestPathsBackdatedLeafUnderDistrustedRoot pins what a backdated notBefore
// does: the leaf passes, because notBefore is all there is to go on, and the
// pass says it rests on a date the issuer chose.
func TestPathsBackdatedLeafUnderDistrustedRoot(t *testing.T) {
	g := newGenY(t)
	cutoff := pathsNow.AddDate(0, -1, 0)
	backdated := pathsMint(t, pathsCertOpts{
		cn: "backdated.test", dns: []string{"backdated.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: cutoff.AddDate(0, 0, -1), notAfter: pathsNow.AddDate(0, 0, 30),
	}, g.inter)
	opts := g.opts()
	opts.Stores = []PathStore{
		{ID: "distrusting", Roots: []*x509.Certificate{g.newRoot.cert},
			DistrustAfter: map[string]time.Time{sha256Hex(g.newRoot.cert): cutoff}},
		{ID: "plain", Roots: []*x509.Certificate{g.newRoot.cert}},
	}
	r := analyze(t, []*x509.Certificate{backdated.cert, g.inter.cert}, opts)
	wantVerdict(t, result(t, r, "distrusting"), PathValidates, ReasonDistrustDateApprox)
	// A root with no cut-off has nothing to approximate.
	wantVerdict(t, result(t, r, "plain"), PathValidates)
}

// p256CAFixture is a chain whose CAs use the given curves, with a P-256 leaf
// throughout: a P-256 leaf is out of scope and must never be reported.
func p256CAFixture(t *testing.T, rootCurve, interCurve elliptic.Curve) (root, inter, leaf *pathsCA) {
	t.Helper()
	key := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	root = pathsMint(t, pathsCertOpts{cn: "Curve Root", isCA: true, key: key(rootCurve)}, nil)
	inter = pathsMint(t, pathsCertOpts{cn: "Curve Issuer", isCA: true, key: key(interCurve)}, root)
	leaf = pathsMint(t, pathsCertOpts{
		cn: "curve.test", dns: []string{"curve.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: pathsNow.AddDate(0, 0, -10), notAfter: pathsNow.AddDate(0, 0, 180), key: key(elliptic.P256()),
	}, inter)
	return root, inter, leaf
}

// TestPathsP256CA: only a store with a cut-off objects, only to a CA key, and
// it is a warning up to the cut-off and a failure from that instant on.
func TestPathsP256CA(t *testing.T) {
	cutoff := time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)
	p256, p384 := elliptic.P256(), elliptic.P384()
	for _, tt := range []struct {
		name        string
		root, inter elliptic.Curve
		subjects    []string
	}{
		{"leaf only", p384, p384, nil},
		{"intermediate", p384, p256, []string{"Curve Issuer"}},
		{"root", p256, p384, []string{"Curve Root"}},
		{"both", p256, p256, []string{"Curve Issuer", "Curve Root"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, inter, leaf := p256CAFixture(t, tt.root, tt.inter)
			opts := PathsOptions{Stores: []PathStore{
				{ID: "chrome", Roots: []*x509.Certificate{root.cert}, P256CADistrust: cutoff},
				{ID: "other", Roots: []*x509.Certificate{root.cert}},
			}}
			for _, at := range []time.Time{pathsNow, cutoff.Add(-time.Second), cutoff} {
				opts.CurrentTime = at
				r := analyze(t, []*x509.Certificate{leaf.cert, inter.cert}, opts)
				wantVerdict(t, result(t, r, "other"), PathValidates)

				res := result(t, r, "chrome")
				want := PathValidates
				if len(tt.subjects) > 0 && !at.Before(cutoff) {
					want = PathFails
				}
				if res.Verdict != want {
					t.Errorf("at %s: verdict %s, want %s", at, res.Verdict, want)
				}
				var got []string
				for _, f := range res.Findings {
					if f.Reason != ReasonP256CA {
						t.Errorf("at %s: unexpected finding %+v", at, f)
					}
					got = append(got, f.Subject)
				}
				if !slices.Equal(got, tt.subjects) {
					t.Errorf("at %s: subjects %v, want %v", at, got, tt.subjects)
				}
			}
		})
	}
}

// TestPathsP256CAWithAnotherPath: a P-256 cross-sign is harmless while a path
// without it does as well, and is reported when what is left does worse.
func TestPathsP256CAWithAnotherPath(t *testing.T) {
	cutoff := pathsNow.AddDate(0, 1, 0)
	root, inter, leaf := p256CAFixture(t, elliptic.P384(), elliptic.P384())
	p256Root := pathsMint(t, pathsCertOpts{cn: "P-256 Root", isCA: true}, nil)
	cross := pathsMint(t, pathsCertOpts{isCA: true, subject: &inter.cert.Subject, key: inter.key}, p256Root)
	opts := PathsOptions{
		Stores: []PathStore{{ID: "chrome",
			Roots: []*x509.Certificate{root.cert, p256Root.cert}, P256CADistrust: cutoff}},
		Intermediates: []*x509.Certificate{inter.cert},
	}
	for _, tt := range []struct {
		name          string
		sent          []*x509.Certificate
		at            time.Time
		verdict       PathVerdict
		reasons       []PathReason
		wantRemaining bool
	}{
		{"both sent, before", []*x509.Certificate{leaf.cert, inter.cert, cross.cert}, pathsNow, PathValidates, nil, false},
		{"both sent, after", []*x509.Certificate{leaf.cert, inter.cert, cross.cert}, cutoff, PathValidates, nil, false},
		{"P-256 path sent, before", []*x509.Certificate{leaf.cert, cross.cert}, pathsNow, PathValidates, []PathReason{ReasonP256CA}, true},
		{"P-256 path sent, after", []*x509.Certificate{leaf.cert, cross.cert}, cutoff, PathNeedsIntermediate, []PathReason{ReasonMissingIntermediate, ReasonP256CA}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts.CurrentTime = tt.at
			res := result(t, analyze(t, tt.sent, opts), "chrome")
			wantVerdict(t, res, tt.verdict, tt.reasons...)
			if tt.wantRemaining && !strings.Contains(res.Findings[0].Detail, "did not send") {
				t.Errorf("detail should say what is left: %q", res.Findings[0].Detail)
			}
		})
	}
}

// TestPathsP256CALeafExpiresFirst: a leaf that is gone before the cut-off never
// fails on it, so the finding is about the renewal.
func TestPathsP256CALeafExpiresFirst(t *testing.T) {
	root, inter, leaf := p256CAFixture(t, elliptic.P384(), elliptic.P256())
	for cutoff, want := range map[time.Time]string{
		leaf.cert.NotAfter.Add(-time.Hour): "replace the certificate",
		leaf.cert.NotAfter.Add(time.Hour):  "the leaf expires first",
	} {
		r := analyze(t, []*x509.Certificate{leaf.cert, inter.cert}, PathsOptions{
			Stores:      []PathStore{{ID: "chrome", Roots: []*x509.Certificate{root.cert}, P256CADistrust: cutoff}},
			CurrentTime: pathsNow,
		})
		res := result(t, r, "chrome")
		wantVerdict(t, res, PathValidates, ReasonP256CA)
		if !strings.Contains(res.Findings[0].Detail, want) {
			t.Errorf("detail %q lacks %q", res.Findings[0].Detail, want)
		}
	}
}

// TestPathsP256CAWithoutALeaf: input that is only CA certificates, such as
// certbot's chain.pem, has a CA where the leaf goes, and it counts.
func TestPathsP256CAWithoutALeaf(t *testing.T) {
	cutoff := pathsNow.AddDate(0, 1, 0)
	root, inter, _ := p256CAFixture(t, elliptic.P384(), elliptic.P256())
	for at, want := range map[time.Time]PathVerdict{pathsNow: PathValidates, cutoff: PathFails} {
		r := analyze(t, []*x509.Certificate{inter.cert}, PathsOptions{
			Stores:      []PathStore{{ID: "chrome", Roots: []*x509.Certificate{root.cert}, P256CADistrust: cutoff}},
			CurrentTime: at,
		})
		wantVerdict(t, result(t, r, "chrome"), want, ReasonP256CA)
	}
}

// TestPathsP256CACleanPathExpiresFirst: a clean path is no comfort when it is
// gone by the cut-off and the leaf is not.
func TestPathsP256CACleanPathExpiresFirst(t *testing.T) {
	p384Root, inter, leaf := p256CAFixture(t, elliptic.P384(), elliptic.P384())
	p256Root := pathsMint(t, pathsCertOpts{cn: "P-256 Root", isCA: true}, nil)
	cross := func(parent *pathsCA, notAfter time.Time) *x509.Certificate {
		return pathsMint(t, pathsCertOpts{isCA: true, subject: &inter.cert.Subject, key: inter.key, notAfter: notAfter}, parent).cert
	}
	cutoff := pathsNow.AddDate(0, 2, 0)
	afterLeaf := leaf.cert.NotAfter.AddDate(0, 1, 0)
	viaP256 := cross(p256Root, time.Time{})
	for _, tt := range []struct {
		name     string
		cutoff   time.Time
		notAfter time.Time
		want     []PathReason
	}{
		{"clean path gone by then", cutoff, cutoff.AddDate(0, 0, -1), []PathReason{ReasonP256CA}},
		{"clean path still there", cutoff, cutoff.AddDate(0, 0, 1), nil},
		{"clean path outlives the leaf", afterLeaf, afterLeaf.AddDate(0, 0, -1), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := analyze(t, []*x509.Certificate{leaf.cert, viaP256, cross(p384Root, tt.notAfter)}, PathsOptions{
				Stores: []PathStore{{ID: "chrome",
					Roots: []*x509.Certificate{p384Root.cert, p256Root.cert}, P256CADistrust: tt.cutoff}},
				CurrentTime: pathsNow,
			})
			wantVerdict(t, result(t, r, "chrome"), PathValidates, tt.want...)
		})
	}
}

// TestPathsP256CASameName: two certificates for one P-256 CA are two findings
// a reader can tell apart, before the cut-off and after it.
func TestPathsP256CASameName(t *testing.T) {
	cutoff := pathsNow.AddDate(0, 1, 0)
	root, inter, leaf := p256CAFixture(t, elliptic.P384(), elliptic.P256())
	other, _, _ := p256CAFixture(t, elliptic.P384(), elliptic.P384())
	otherName := pkix.Name{CommonName: "Other Root"}
	other = pathsMint(t, pathsCertOpts{isCA: true, subject: &otherName, key: other.key}, nil)
	cross := pathsMint(t, pathsCertOpts{isCA: true, subject: &inter.cert.Subject, key: inter.key}, other)
	for _, at := range []time.Time{pathsNow, cutoff} {
		r := analyze(t, []*x509.Certificate{leaf.cert, inter.cert, cross.cert}, PathsOptions{
			Stores:      []PathStore{{ID: "chrome", Roots: []*x509.Certificate{root.cert, other.cert}, P256CADistrust: cutoff}},
			CurrentTime: at,
		})
		f := result(t, r, "chrome").Findings
		if len(f) != 2 || f[0].Detail == f[1].Detail {
			t.Errorf("at %s: want two distinct findings, got %+v", at, f)
		}
	}
}

func TestPathsLifetimeBeyondBaselineRequirements(t *testing.T) {
	g := newGenY(t)
	// Issued 2026-06-01, when BR section 6.3.2 allowed 200 days.
	long := pathsMint(t, pathsCertOpts{
		cn: "example.test", dns: []string{"example.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2027, time.June, 1, 0, 0, 0, 0, time.UTC),
	}, g.inter)
	r := analyze(t, []*x509.Certificate{long.cert, g.inter.cert}, g.opts())
	if len(r.LeafFindings) != 1 || r.LeafFindings[0].Reason != ReasonLifetime {
		t.Fatalf("leaf findings %+v, want one lifetime finding", r.LeafFindings)
	}
	if !strings.Contains(r.LeafFindings[0].Detail, "allows 200") {
		t.Errorf("lifetime detail should name the 200-day limit: %q", r.LeafFindings[0].Detail)
	}

	// A private PKI that no store trusts is not bound by the BRs.
	opts := g.opts()
	opts.Stores = []PathStore{{ID: "none", Roots: []*x509.Certificate{pathsMint(t, pathsCertOpts{cn: "x", isCA: true}, nil).cert}}}
	r = analyze(t, []*x509.Certificate{long.cert, g.inter.cert}, opts)
	if len(r.LeafFindings) != 0 {
		t.Errorf("lifetime judged for a chain no store trusts: %+v", r.LeafFindings)
	}
}

func TestPathsLeafIsSortedOutOfTheInput(t *testing.T) {
	g := newGenY(t)
	r := analyze(t, []*x509.Certificate{g.inter.cert, nil, g.leaf.cert}, g.opts())
	if !r.Leaf.Equal(g.leaf.cert) {
		t.Errorf("leaf is %s, want example.test", r.Leaf.Subject.CommonName)
	}
}

// TestPathsRefusesMoreThanOneChain: only one leaf is checked, so input that
// holds a second chain, a second leaf or a stray root has to be refused rather
// than reported on as if the rest were not there.
func TestPathsRefusesMoreThanOneChain(t *testing.T) {
	g := newGenY(t)
	other := pathsMint(t, pathsCertOpts{cn: "other.test", dns: []string{"other.test"}}, g.oldRoot)
	sibling := pathsMint(t, pathsCertOpts{cn: "sibling.test", dns: []string{"sibling.test"}}, g.inter)
	stray := pathsMint(t, pathsCertOpts{cn: "Stray Root", isCA: true}, nil)
	for name, sent := range map[string][]*x509.Certificate{
		"two chains":          {g.leaf.cert, g.inter.cert, other.cert},
		"two leaves":          {g.leaf.cert, sibling.cert, g.inter.cert},
		"unrelated root":      {g.leaf.cert, g.inter.cert, stray.cert},
		"second listed first": {other.cert, g.leaf.cert, g.inter.cert},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := AnalyzePaths(sent, g.opts())
			if err == nil || !strings.Contains(err.Error(), "separate chains") {
				t.Errorf("err = %v, want it refused as more than one chain", err)
			}
		})
	}

	// One chain, however it is sent: duplicated, with its roots, with the
	// cross-sign beside the root it stands in for.
	for name, sent := range map[string][]*x509.Certificate{
		"duplicate leaf": {g.leaf.cert, g.leaf.cert, g.inter.cert},
		"with roots":     {g.leaf.cert, g.inter.cert, g.cross.cert, g.newRoot.cert, g.oldRoot.cert},
		"leaf alone":     {g.leaf.cert},
	} {
		t.Run(name, func(t *testing.T) {
			r := analyze(t, sent, g.opts())
			if !r.Leaf.Equal(g.leaf.cert) {
				t.Errorf("leaf is %s, want example.test", r.Leaf.Subject.CommonName)
			}
		})
	}
}

// TestPathsSameNamedRootsAreTwoFindings: two roots that share a name but not
// a key are two roots, and a store that lacks both has two findings.
func TestPathsSameNamedRootsAreTwoFindings(t *testing.T) {
	rootA := pathsMint(t, pathsCertOpts{cn: "Same Root", isCA: true}, nil)
	rootB := pathsMint(t, pathsCertOpts{cn: "Same Root", isCA: true}, nil)
	viaA := pathsMint(t, pathsCertOpts{cn: "Inter", isCA: true}, rootA)
	interName := viaA.cert.Subject
	viaB := pathsMint(t, pathsCertOpts{isCA: true, subject: &interName, key: viaA.key}, rootB)
	leaf := pathsMint(t, pathsCertOpts{
		cn: "same.test", dns: []string{"same.test"}, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: pathsNow.AddDate(0, 0, -10), notAfter: pathsNow.AddDate(0, 0, 80),
	}, viaA)
	other := pathsMint(t, pathsCertOpts{cn: "Other Root", isCA: true}, nil)

	r := analyze(t, []*x509.Certificate{leaf.cert, viaA.cert, viaB.cert}, PathsOptions{
		Stores:      []PathStore{{ID: "neither", Roots: []*x509.Certificate{other.cert}}},
		KnownRoots:  []*x509.Certificate{rootA.cert, rootB.cert},
		CurrentTime: pathsNow,
	})
	res := result(t, r, "neither")
	n := 0
	for _, f := range res.Findings {
		if f.Reason == ReasonRootAbsent {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d root-absent findings, want one per root: %+v", n, res.Findings)
	}
}

func TestPathsEmptyChain(t *testing.T) {
	if _, err := AnalyzePaths(nil, PathsOptions{}); err == nil {
		t.Error("an empty chain must be an error")
	}
	if _, err := AnalyzePaths([]*x509.Certificate{nil}, PathsOptions{}); err == nil {
		t.Error("a chain of nils must be an error")
	}
}

func TestPathsJSON(t *testing.T) {
	g := newGenY(t)
	r := analyze(t, []*x509.Certificate{g.leaf.cert, g.inter.cert}, g.opts(g.cross.cert))
	data, err := json.Marshal(NewJSONPaths("example.test", r))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{
		`"verdict":"validates"`, `"verdict":"needs intermediate"`, `"problem":"missing intermediate"`,
		`"source":"bundled"`, `"source":"store"`, `"leafFindings":[]`, `"ok":true`, `"ok":false`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "null") {
		t.Errorf("JSON has a null:\n%s", out)
	}
}

func TestPathVerdictAndReasonStrings(t *testing.T) {
	for v, want := range map[PathVerdict]string{PathFails: "fails", PathNeedsIntermediate: "needs intermediate", PathValidates: "validates"} {
		if v.String() != want {
			t.Errorf("%d: %q, want %q", v, v, want)
		}
	}
	seen := map[string]bool{}
	for r := ReasonRootAbsent; r <= ReasonP256CA; r++ {
		s := r.String()
		if s == "" || seen[s] {
			t.Errorf("reason %d: empty or duplicate name %q", r, s)
		}
		seen[s] = true
	}
}

func TestExtKeyUsageNames(t *testing.T) {
	c := &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{
		x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning,
		x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning,
		x509.ExtKeyUsageAny, x509.ExtKeyUsageIPSECUser,
	}}
	got := ekuList(c)
	for _, want := range []string{"serverAuth", "clientAuth", "codeSigning", "emailProtection", "timeStamping", "OCSPSigning", "anyExtendedKeyUsage", "EKU "} {
		if !strings.Contains(got, want) {
			t.Errorf("ekuList %q lacks %q", got, want)
		}
	}
	if ekuList(&x509.Certificate{}) != "absent" {
		t.Error("no EKU should read as absent")
	}
}
