package engine

import (
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"regexp"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/moflib"
)

// errOtherCertificate: the LCM cannot decrypt the credentials of the MOF. It is what a
// node gets between its registration with a new certificate and the compilation that
// follows on the server. Applying it could only fail, so the agent waits.
var errOtherCertificate = errors.New("its credentials are encrypted for another certificate than the one of this node; waiting for the server to compile it again")

// cmsBlock is an encrypted credential in a MOF. The line breaks are the two characters
// \n, or \r\n, of a MOF string.
var cmsBlock = regexp.MustCompile(`(?s)-----BEGIN CMS-----(.*?)-----END CMS-----`)

var cmsSpace = strings.NewReplacer(`\n`, "", `\r`, "", "\n", "", "\r", "", " ", "", "\t", "")

// encryptedForOther reports whether a credential of the MOF has recipients, and none is
// the certificate with this serial number. A block that cannot be read is left to DSC.
func encryptedForOther(mof []byte, serial *big.Int) bool {
	for _, m := range cmsBlock.FindAllStringSubmatch(moflib.DecodeText(mof), -1) {
		der, err := base64.StdEncoding.DecodeString(cmsSpace.Replace(m[1]))
		if err != nil {
			continue
		}
		if found, ok := cmsSerials(der); ok && !containsSerial(found, serial) {
			return true
		}
	}
	return false
}

func containsSerial(list []*big.Int, serial *big.Int) bool {
	for _, n := range list {
		if n.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}

// cmsSerials returns the serial numbers of the recipients of a CMS EnvelopedData (RFC
// 5652). It says false when one of them is not identified that way.
func cmsSerials(der []byte) ([]*big.Int, bool) {
	var content struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &content); err != nil {
		return nil, false
	}
	var enveloped struct {
		Version    int
		Recipients []asn1.RawValue `asn1:"set"`
	}
	raw := content.Content.FullBytes
	if content.Content.Class == asn1.ClassContextSpecific {
		raw = content.Content.Bytes
	}
	if _, err := asn1.Unmarshal(raw, &enveloped); err != nil || len(enveloped.Recipients) == 0 {
		return nil, false
	}
	var out []*big.Int
	for _, r := range enveloped.Recipients {
		var recipient struct {
			Version int
			ID      struct {
				Issuer asn1.RawValue
				Serial *big.Int
			}
		}
		if _, err := asn1.Unmarshal(r.FullBytes, &recipient); err != nil {
			return nil, false
		}
		out = append(out, recipient.ID.Serial)
	}
	return out, true
}
