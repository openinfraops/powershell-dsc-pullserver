package dsc

import (
	"strings"
	"testing"
	"time"
)

// FuzzParseCertTime fuzzes the certificate-date parser used by the
// certificate-rotation handler, on free-form dates sent by the node. Property:
// a blank value must return the zero time with no error (the caller treats "no
// date" as "no rotation"); any other input must parse without panicking.
func FuzzParseCertTime(f *testing.F) {
	for _, s := range []string{
		"", "   ", "2024-05-01T10:00:00Z", "2024-05-01 10:00:00", "05/01/2024",
		"not a date", "\x00\xff", "20240501100000Z", "2024-13-99T99:99:99Z",
		"Mon, 01 May 2024 10:00:00 UTC",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if strings.TrimSpace(value) == "" {
			got, err := parseCertTime(value)
			if err != nil || !got.IsZero() {
				t.Fatalf("parseCertTime(%q) for blank value = (%v, %v), want (zero, nil)", value, got, err)
			}
			return
		}
		parseCertTime(value)
	})
}

// FuzzValidRotationWindow fuzzes the NotBefore/NotAfter sanity check. Property:
// when both dates parse to definite instants and NotBefore is strictly after
// NotAfter, the window must be rejected.
func FuzzValidRotationWindow(f *testing.F) {
	for _, s := range []string{
		"2024-05-01T00:00:00Z", "2024-06-01T00:00:00Z", "", "not a date", "2024-05-01",
	} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, notbefore, notafter string) {
		got := validRotationWindow(notbefore, notafter)
		nb, nbErr := parseCertTime(notbefore)
		na, naErr := parseCertTime(notafter)
		if nbErr == nil && !nb.IsZero() && naErr == nil && !na.IsZero() && nb.After(na) {
			if got {
				t.Fatalf("validRotationWindow(%q,%q)=true but NotBefore is after NotAfter", notbefore, notafter)
			}
		}
	})
}

// FuzzCertNeedsRotation fuzzes the expiry check. Property: a non-positive
// renewal window disables rotation (false, nil).
func FuzzCertNeedsRotation(f *testing.F) {
	for _, s := range []string{
		"2024-05-01T00:00:00Z", "", "not a date", "2000-01-01T00:00:00Z",
	} {
		f.Add(s, 30)
	}
	f.Fuzz(func(t *testing.T, notAfter string, renewalDays int) {
		if renewalDays <= 0 {
			got, err := certNeedsRotation(notAfter, renewalDays, time.Now().UTC())
			if err != nil || got {
				t.Fatalf("certNeedsRotation(%q,%d) = (%v,%v), want (false,nil)", notAfter, renewalDays, got, err)
			}
			return
		}
		certNeedsRotation(notAfter, renewalDays, time.Now().UTC())
	})
}

// FuzzCertificateReplaced fuzzes the thumbprint-change detection. Property: an
// empty new thumbprint is never a replacement, and when the old thumbprint is
// empty and the new one is not, it is always a replacement.
func FuzzCertificateReplaced(f *testing.F) {
	for _, s := range []string{"", "  ", "A4E3F2", "abcdef", "E7BCBD5C"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, oldThumb, newThumb string) {
		got := certificateReplaced(oldThumb, newThumb)
		if strings.TrimSpace(newThumb) == "" && got {
			t.Fatalf("certificateReplaced(%q,%q)=true but new thumbprint is empty", oldThumb, newThumb)
		}
		if strings.TrimSpace(oldThumb) == "" && strings.TrimSpace(newThumb) != "" && !got {
			t.Fatalf("certificateReplaced(%q,%q)=false but old is empty and new is non-empty", oldThumb, newThumb)
		}
	})
}

// FuzzParsePublicKeyField fuzzes the base64/DER PublicKey field parser. The
// field is supplied by the node and is fully attacker-controlled. Property:
// arbitrary input must parse without panicking; a blank value returns both
// values empty.
func FuzzParsePublicKeyField(f *testing.F) {
	for _, s := range []string{
		"", "   ", "MIIBCgKCAQEA...QIDAQAB;1.2.840.113549.1.1.1", "not-base64",
		"\x00\x01\x02", ";a;b", strings.Repeat("A", 1000),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if strings.TrimSpace(value) == "" {
			pub, alg := parsePublicKeyField(value)
			if pub != "" || alg != "" {
				t.Fatalf("parsePublicKeyField(%q) = (%q,%q), want (\"\",\"\")", value, pub, alg)
			}
			return
		}
		parsePublicKeyField(value)
	})
}

// FuzzExtractRebootRequester fuzzes the StatusData scanning that identifies the
// resource that requested a reboot. Each StatusData entry is a JSON string from
// the node. Property: arbitrary entries must never panic; the result is a plain
// identifier (never NUL-carrying, never an empty-for-nonempty panic).
func FuzzExtractRebootRequester(f *testing.F) {
	for _, s := range []string{
		`[{"RebootRequested":true,"ModuleName":"A","SourceInfo":"B","ResourceId":"C"}]`,
		`[{"RebootRequested":"True","ModuleName":"A"}]`,
		`[]`,
		`[{"RebootRequested":true}]`,
		`[not json]`,
		`[]`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data string) {
		out := extractRebootRequester(strings.Split(data, "\n"))
		if strings.ContainsRune(out, '\x00') {
			t.Fatalf("extractRebootRequester(%q) returned a NUL-bearing identifier %q", data, out)
		}
	})
}

// FuzzIsValidGUID fuzzes the registration AgentId GUID checker (SEC2/F13,
// roadmap item 1). Property: when it reports valid, the input normalises to
// exactly 32 hex characters after stripping dashes/braces/whitespace.
func FuzzIsValidGUID(f *testing.F) {
	for _, s := range []string{
		"E7BCBD5C-368C-11EE-9B28-005056B8B9CC",
		"{E7BCBD5C-368C-11EE-9B28-005056B8B9CC}",
		"E7BCBD5C368C11EE9B28005056B8B9CC",
		"", "not-a-guid", "E7BCBD5C-368C-11EE-9B28-005056B8B9C",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !isValidGUID(s) {
			return
		}
		hex := strings.NewReplacer("-", "", "{", "", "}", "").Replace(strings.TrimSpace(s))
		if len(hex) != 32 {
			t.Fatalf("isValidGUID(%q)=true but normalised length is %d (want 32)", s, len(hex))
		}
	})
}

// FuzzValidNodeName fuzzes the dsc-side node-name validator, which delegates to
// the single source of truth (service.ValidNodeName). It sits on the path that
// hands the name to the DSC compiler / builds a path from it. Property: a name
// the validator ACCEPTS contains none of `/`, `\`, `..`, NUL, whitespace, and is
// at most 63 characters.
func FuzzValidNodeName(f *testing.F) {
	for _, s := range []string{
		"web-01", "RWAPPSAIGUI001", "a", "a.b_c-d", "web-prod-01.corp.example.com",
		"", `..\..\x`, "a/b", "a..b", "..", "a b", "a;b", "café",
		strings.Repeat("a", 63), strings.Repeat("a", 300),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ok := validNodeName(s)
		bad := strings.Contains(s, "..") || strings.ContainsAny(s, "/\\\x00\n\r\t ") || len(s) > 63
		if ok && bad {
			t.Fatalf("validNodeName(%q)=true but the name is unsafe (forbidden char / traversal / too long)", s)
		}
		if ok {
			if len(s) < 1 || len(s) > 63 {
				t.Fatalf("validNodeName(%q)=true but length %d not in [1,63]", s, len(s))
			}
			for i := 0; i < len(s); i++ {
				c := s[i]
				switch {
				case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
				case c == '.' || c == '_' || c == '-':
				default:
					t.Fatalf("validNodeName(%q)=true but byte %q is outside [A-Za-z0-9._-]", s, c)
				}
			}
		}
	})
}
