package store

import (
	"strings"
	"testing"
)

// FuzzNormalizeTagKey fuzzes the tag-key normalisation that makes key lookup
// case-insensitive. Property: it is idempotent (normalising twice is the same as
// once), which is what makes repeated lookups stable.
func FuzzNormalizeTagKey(f *testing.F) {
	for _, s := range []string{"Env", "  env  ", "Tier", "", "PROD-DB", "é", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, key string) {
		a := normalizeTagKey(key)
		if b := normalizeTagKey(a); b != a {
			t.Fatalf("normalizeTagKey(%q) = %q, but normalising again gives %q (not idempotent)", key, a, b)
		}
	})
}

// FuzzNameMatchesRule fuzzes the case-insensitive regex node-name matcher
// (R3). Property: an empty pattern never matches, and an invalid (uncompilable)
// pattern must never panic — it returns false.
func FuzzNameMatchesRule(f *testing.F) {
	for _, s := range []string{
		"web-01", "WEB01", "rwappsaigui001", "", "web.*", "[", "(?P<oops>",
		"web-\\d+", "café", "\x00",
	} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, nodeName, pattern string) {
		if pattern == "" {
			if nameMatchesRule(nodeName, pattern) {
				t.Fatalf("nameMatchesRule(%q, \"\")=true but empty pattern must never match", nodeName)
			}
			return
		}
		nameMatchesRule(nodeName, pattern)
	})
}

// FuzzTagsMatchRule fuzzes the tag key/value membership matcher. Property: a
// result of true requires the key (in normalised form) to be present in the tag
// map; a blank key is never a match.
func FuzzTagsMatchRule(f *testing.F) {
	for _, s := range []string{"env", "prod", "Tier", "web-01", "", "  x  "} {
		f.Add(s, s, s, s)
	}
	f.Fuzz(func(t *testing.T, key, value, tagKey1, tagVal1 string) {
		tags := map[string][]string{}
		if tagKey1 != "" {
			tags[tagKey1] = []string{tagVal1}
		}
		if key == "" {
			if tagsMatchRule(tags, key, value) {
				t.Fatalf("tagsMatchRule(%#v, %q, %q)=true but a blank key must never match", tags, key, value)
			}
			return
		}
		got := tagsMatchRule(tags, key, value)
		if got {
			found := false
			for k := range tags {
				if normalizeTagKey(k) == normalizeTagKey(key) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("tagsMatchRule(%#v, %q, %q)=true but no tag has the normalised key %q", tags, key, value, normalizeTagKey(key))
			}
		}
	})
}

// FuzzRuleMatchesNode fuzzes the top-level rule dispatcher. Property: a "name"
// (or any unrecognised) match_on never matches, so a bare node-name rule is
// always a no-op.
func FuzzRuleMatchesNode(f *testing.F) {
	f.Fuzz(func(t *testing.T, matchOn, namePattern, tagKey, tagValue, nodeName string) {
		if matchOn == "name" || (matchOn != "tag" && matchOn != "both") {
			if ruleMatchesNode(matchOn, namePattern, tagKey, tagValue, nodeName, nil) {
				t.Fatalf("ruleMatchesNode(matchOn=%q,...)=true but a non tag/both rule must never match", matchOn)
			}
		}
	})
}

// FuzzValidateRuleMatchOn fuzzes the R3 membership-rule validator. Property: an
// error-free validation requires match_on to be "tag" or "both" with a non-blank
// tag_key; "name" or any other match_on is rejected.
func FuzzValidateRuleMatchOn(f *testing.F) {
	for _, s := range []string{"tag", "both", "name", "", "TAG", "  both  ", "Env"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, matchOn, tagKey string) {
		err := validateRuleMatchOn(matchOn, tagKey)
		if err == nil {
			if matchOn != "tag" && matchOn != "both" {
				t.Fatalf("validateRuleMatchOn(%q,%q) returned nil for a non tag/both match_on", matchOn, tagKey)
			}
			if strings.TrimSpace(tagKey) == "" {
				t.Fatalf("validateRuleMatchOn(%q,%q) returned nil with a blank tag_key", matchOn, tagKey)
			}
		}
	})
}
