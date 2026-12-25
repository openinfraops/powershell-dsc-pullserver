package diag

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestDescribeEKUs(t *testing.T) {
	docEncryption := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 80, 1}
	for name, c := range map[string]struct {
		cert x509.Certificate
		want string
	}{
		"client auth": {x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, "ekus=clientAuth"},
		"client auth and document encryption": {x509.Certificate{
			ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{docEncryption},
		}, "ekus=clientAuth,documentEncryption"},
		"none":        {x509.Certificate{}, ""},
		"unknown OID": {x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4}}}, "ekus=oid:1.2.3.4"},
	} {
		if got := describeEKUs(&c.cert); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
