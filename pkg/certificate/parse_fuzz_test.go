package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"testing"
	"time"
)

// FuzzParseCertificatesReport feeds the input parser every command reads a
// chain through (PEM bundles, DER, PKCS#7, Kubernetes secrets): bytes from a
// file, stdin or a pipe, never trusted. It must never panic, and a certificate
// it returns must be one that crypto/x509 parsed.
func FuzzParseCertificatesReport(f *testing.F) {
	leaf, root, leafPEM, rootPEM := generateTestChain()
	chain := []byte(leafPEM + rootPEM)
	f.Add(chain)
	f.Add(leaf.Raw)
	f.Add(buildPKCS7(f, leaf, root))
	f.Add(kubeSecret(f, map[string][]byte{"tls.crt": chain, "ca.crt": []byte(rootPEM)}))
	f.Add(append([]byte("junk before\n"), chain...))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{0x30, 0x82, 0x01})
	f.Add([]byte(`{"data":{"tls.crt":"AAAA"}}`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		certs, _, err := ParseCertificatesReport(data)
		if err != nil {
			return
		}
		for _, c := range certs {
			if c == nil || c.Certificate == nil {
				t.Fatal("nil certificate returned without an error")
			}
		}
	})
}

// FuzzSCTs feeds the SCT list extension of a certificate to SCTs. The list is
// TLS-encoded inside an OCTET STRING and read by hand, with lengths taken from
// the certificate, so a short or lying length must end in an error.
func FuzzSCTs(f *testing.F) {
	logID, _ := base64.StdEncoding.DecodeString(argon2026h1)
	ts := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	one := opaque16(serializedSCT(f, logID, ts))
	for _, list := range [][]byte{
		opaque16(one),
		opaque16(append(one, opaque16(serializedSCT(f, make([]byte, 32), ts))...)),
		opaque16(nil),
		one,
	} {
		value, err := asn1.Marshal(list)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(value)
	}
	f.Add([]byte{0x04, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, value []byte) {
		cert := &x509.Certificate{Extensions: []pkix.Extension{{Id: oidSCTList, Value: value}}}
		scts, err := SCTs(cert)
		if err == nil && len(scts) > len(value) {
			t.Fatalf("%d SCTs from %d bytes", len(scts), len(value))
		}
	})
}

// FuzzOtherSANs feeds the SAN extension of a certificate to OtherSANs, which
// reads the forms crypto/x509 drops. Every value it returns reaches the
// terminal, so besides not panicking, none may keep a character
// sanitizeSANText strips.
func FuzzOtherSANs(f *testing.F) {
	upn := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	dn, err := asn1.Marshal(pkix.Name{CommonName: "directory.example.com"}.ToRDNSequence())
	if err != nil {
		f.Fatal(err)
	}
	for _, names := range [][]asn1.RawValue{
		{otherNameValue(f, upn, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte("alice\x1b[31m@example.com")})},
		{otherNameValue(f, upn, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagBMPString, Bytes: []byte{0, 'a', 0x20, 0x2e}})},
		{
			{Class: asn1.ClassContextSpecific, Tag: sanRegisteredID, Bytes: []byte{0x2b, 0x06, 0x01}},
			{Class: asn1.ClassContextSpecific, Tag: sanDirectoryName, IsCompound: true, Bytes: dn},
			{Class: asn1.ClassContextSpecific, Tag: sanX400Address, IsCompound: true, Bytes: []byte{0x05, 0x00}},
		},
		{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("example.com")}},
	} {
		value, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
			Bytes: concatRaw(f, names),
		})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(value)
	}
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, value []byte) {
		cert := &x509.Certificate{Extensions: []pkix.Extension{{Id: oidSubjectAltName, Value: value}}}
		for _, name := range OtherSANs(cert) {
			if sanitizeSANText(name.Type) != name.Type || sanitizeSANText(name.Value) != name.Value {
				t.Fatalf("unsanitized name %+q", name)
			}
		}
	})
}
