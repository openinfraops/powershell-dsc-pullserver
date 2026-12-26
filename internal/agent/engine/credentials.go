package engine

import (
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"regexp"
	"slices"
	"strings"

	"github.com/openinfraops/powershell-dsc-pullserver/internal/moflib"
)

// ErrOtherCertificate: the LCM cannot decrypt the credentials of the MOF. It is what a
// node gets between its registration with a new certificate and the compilation that
// follows on the server. Applying it could only fail, so the agent waits.
var ErrOtherCertificate = errors.New("its credentials are encrypted for another certificate than the one of this node; waiting for the server to compile it again")

// cmsBlock is an encrypted credential in a MOF. The line breaks are the two characters
// \n, or \r\n, of a MOF string.
var cmsBlock = regexp.MustCompile(`(?s)-----BEGIN CMS-----(.*?)-----END CMS-----`)

var cmsSpace = strings.NewReplacer(`\n`, "", `\r`, "", "\n", "", "\r", "", " ", "", "\t", "")

// CredentialReader returns the index of the first certificate, given by serial number,
// that reads every credential of the MOF. It returns -1 when the MOF has none, and
// ErrOtherCertificate when no certificate reads them all. A block that cannot be parsed
// is left to DSC.
func CredentialReader(mof []byte, serials []*big.Int) (int, error) {
	var blocks [][]*big.Int
	for _, m := range cmsBlock.FindAllStringSubmatch(moflib.DecodeText(mof), -1) {
		der, err := base64.StdEncoding.DecodeString(cmsSpace.Replace(m[1]))
		if err != nil {
			continue
		}
		if recipients, ok := cmsSerials(der); ok {
			blocks = append(blocks, recipients)
		}
	}
	if len(blocks) == 0 {
		return -1, nil
	}
	for i, serial := range serials {
		other := slices.ContainsFunc(blocks, func(recipients []*big.Int) bool {
			return !slices.ContainsFunc(recipients, func(n *big.Int) bool { return n.Cmp(serial) == 0 })
		})
		if !other {
			return i, nil
		}
	}
	return -1, ErrOtherCertificate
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
