package version

import "testing"

// TestCompare exercises the ordering shared by the in-app release check and the
// database upgrade detection. The key property: a release candidate orders
// strictly between an earlier candidate and the final release, so a server
// running a candidate is told the final release exists but a server on the final
// release is never offered a candidate.
func TestCompare(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want int
	}{
		// Numeric segments decide first (not lexicographically).
		{"numeric ordering not lexicographic", "1.9.0", "1.16.0", -1},
		{"patch bump", "1.16.0", "1.16.1", -1},
		{"major bump", "1.16.0", "2.0.0", -1},
		{"equal", "2.0.0", "2.0.0", 0},
		{"leading v ignored", "v2.0.0", "2.0.0", 0},
		{"leading V ignored", "V2.0.0", "2.0.0", 0},
		{"build metadata ignored", "2.0.0+build7", "2.0.0", 0},

		// Release-candidate ordering: rc1 < rc2 < final.
		{"rc1 older than rc2", "2.0.0-rc1", "2.0.0-rc2", -1},
		{"rc2 newer than rc1", "2.0.0-rc2", "2.0.0-rc1", 1},
		{"rc2 older than final", "2.0.0-rc2", "2.0.0", -1},
		{"final newer than rc2", "2.0.0", "2.0.0-rc2", 1},
		{"rc1 equal rc1", "2.0.0-rc1", "2.0.0-rc1", 0},
		{"rc10 newer than rc2", "2.0.0-rc10", "2.0.0-rc2", 1},
		{"rc0 older than rc1", "2.0.0-rc0", "2.0.0-rc1", -1},
		{"rc still older than final", "2.0.0-rc0", "2.0.0", -1},

		// An unrecognised prerelease suffix is the lowest candidate.
		{"beta older than final", "2.0.0-beta1", "2.0.0", -1},
		{"beta older than rc1", "2.0.0-beta1", "2.0.0-rc1", -1},

		// Upgrade across the release sequence.
		{"1.16.0 to rc1", "1.16.0", "2.0.0-rc1", -1},

		// Unparseable values are never comparable.
		{"dev not comparable", "dev", "2.0.0", 0},
		{"empty not comparable", "", "2.0.0", 0},
		{"malformed not comparable", "2.0.x", "2.0.0", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Compare(c.a, c.b)
			if c.want != 0 {
				if !ok {
					t.Fatalf("Compare(%q, %q) expected comparable, got ok=false", c.a, c.b)
				}
			}
			if got != c.want {
				t.Fatalf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
			}
		})
	}
}
