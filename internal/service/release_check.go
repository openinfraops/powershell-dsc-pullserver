package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/platform/version"
)

type githubLatestRelease struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
}

type ReleaseCheckResult struct {
	CurrentVersion   string
	LatestRelease    string
	LatestReleaseURL string
	UpdateAvailable  bool
}

// isNewerVersion reports whether tag is a strictly newer version than current.
// It compares dotted numeric segments in order (not lexicographically), and on
// equal segments a version without a "-rcN" suffix (the final release) is newer
// than one with a suffix, with two "-rcN" suffixes comparing by N. This means a
// server running a release candidate is told the final release exists, while a
// server on the final release is never offered a candidate (or an older one). A
// value that cannot be parsed as a numeric version (e.g. "dev", or a malformed
// upstream tag) is never treated as newer, so an unparseable tag never reports an
// update.
func isNewerVersion(tag, current string) bool {
	cmp, ok := version.Compare(tag, current)
	return ok && cmp > 0
}

// safeReleaseTag reports whether a release tag can be rendered as plain text.
// Release tags are git ref names and are normally version-like; reject any that
// carry HTML- or attribute-sensitive characters so an attacker-controlled tag
// can never inject markup.
func safeReleaseTag(tag string) bool {
	if tag == "" {
		return false
	}
	return !strings.ContainsAny(tag, `<>&"'`)
}

// safeReleaseURL reports whether a release URL is a plain http(s) link. Only
// these are allowed so a malicious tag or URL from the upstream release source
// can never become an executable (e.g. javascript:) or attribute-breaking link.
func safeReleaseURL(u string) bool {
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	if parsed.Host == "" {
		return false
	}
	// Reject characters that never belong in a release link and could be abused
	// to break out of an attribute (or be interpreted) in any HTML context.
	if strings.ContainsAny(u, "<>\"'` \t\r\n") {
		return false
	}
	return true
}

func CheckLatestRelease(currentVersion string) (ReleaseCheckResult, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	// The GitHub "latest" endpoint already returns only the most recent STABLE
	// (non-prerelease) release, never a release candidate. Keeping it means a
	// production server is never offered a candidate — and the comparison below
	// then correctly tells a server that is itself running a candidate that the
	// final release now exists.
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/openinfraops/powershell-dsc-pullserver/releases/latest", nil)
	if err != nil {
		return ReleaseCheckResult{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "go-dsc-pull-release-check")

	resp, err := client.Do(req)
	if err != nil {
		return ReleaseCheckResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ReleaseCheckResult{}, fmt.Errorf("github api returned status %d", resp.StatusCode)
	}

	var rel githubLatestRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return ReleaseCheckResult{}, err
	}

	// Sanitize the upstream values before they are returned to the browser (and
	// persisted): the tag and URL come from the configured release repository,
	// not from the local user, so treat them as untrusted.
	tag := rel.TagName
	url := rel.HTMLURL
	if !safeReleaseTag(tag) {
		tag = ""
	}
	if !safeReleaseURL(url) {
		url = ""
	}

	result := ReleaseCheckResult{
		CurrentVersion:   currentVersion,
		LatestRelease:    tag,
		LatestReleaseURL: url,
		// An update is available only when the latest published release is a
		// strictly newer version than the running build. Using ordering (not
		// equality) means a build that is ahead of the latest published release
		// (e.g. this 1.16.0 build while the newest tag is v1.15.1) reports "no
		// update", which is correct: there is nothing newer to download.
		UpdateAvailable: isNewerVersion(tag, currentVersion),
	}
	return result, nil
}
