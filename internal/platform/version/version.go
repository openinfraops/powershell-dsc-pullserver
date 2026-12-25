// Package version compares dotted numeric versions that may carry a "-rcN"
// release-candidate suffix. It is shared by the in-app release check
// (internal/service) and the database upgrade detection (internal/store) so the
// two can never drift: a release candidate must order between an earlier
// candidate and the final release in both.
package version

import (
	"strconv"
	"strings"
)

// finalRank is the ordering key of a version with no "-rcN" suffix (that is, the
// final release). It is larger than any candidate number so a final release is
// always newer than a candidate of the same numeric version.
const finalRank = 1 << 30

type parsed struct {
	// nums are the dotted integer segments, e.g. [2, 0, 0] for "2.0.0".
	nums []int
	// rank orders versions with equal numeric segments: the final release has
	// finalRank, a "-rcN" candidate has N (so rc2 > rc1 > rc0), and any other
	// unrecognised prerelease suffix is the lowest candidate (-1).
	rank int
}

// Compare returns -1, 0 or +1 when a is older than, equal to, or newer than b
// under the ordering used to decide whether an update is available and whether a
// database upgrade is required. A leading 'v'/'V' and any build ("+") metadata
// are ignored; numeric segments are compared in order (not lexicographically).
// When the numeric segments are equal, a version without a "-rcN" suffix (the
// final release) is newer than one with a suffix, and two "-rcN" suffixes
// compare by N. ok is false when either value cannot be parsed as such a
// version; callers must treat an unparseable value as "not newer" / "not older".
func Compare(a, b string) (int, bool) {
	av, ok := parse(a)
	if !ok {
		return 0, false
	}
	bv, ok := parse(b)
	if !ok {
		return 0, false
	}
	n := len(av.nums)
	if len(bv.nums) > n {
		n = len(bv.nums)
	}
	for i := 0; i < n; i++ {
		x, y := 0, 0
		if i < len(av.nums) {
			x = av.nums[i]
		}
		if i < len(bv.nums) {
			y = bv.nums[i]
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	// Numeric segments are equal: order by release stage (final release newest).
	if av.rank < bv.rank {
		return -1, true
	}
	if av.rank > bv.rank {
		return 1, true
	}
	return 0, true
}

// parse parses a version into its numeric segments and release-stage rank. It
// returns ok=false for an empty or non-numeric value (e.g. "dev", or a malformed
// string) so such a value is never comparable.
func parse(v string) (parsed, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return parsed{}, false
	}
	if v[0] == 'v' || v[0] == 'V' {
		v = v[1:]
	}
	// Build ("+") metadata does not affect ordering in the scheme we use here.
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}

	p := parsed{rank: -1}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		// A prerelease suffix. Only "-rc<N>" is a recognised release candidate
		// (ordering by N); any other suffix is treated as the lowest candidate.
		suffix := v[i+1:]
		if n, err := strconv.Atoi(strings.TrimPrefix(suffix, "rc")); err == nil {
			p.rank = n
		} else {
			p.rank = -1
		}
		v = v[:i]
	} else {
		p.rank = finalRank
	}

	if v == "" {
		return parsed{}, false
	}
	for _, part := range strings.Split(v, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return parsed{}, false
		}
		p.nums = append(p.nums, n)
	}
	return p, true
}
