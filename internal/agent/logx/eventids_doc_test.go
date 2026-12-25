package logx

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"testing"
)

// TestReadmeEventIDsMatchConstants: the table of the README is the table of the code.
func TestReadmeEventIDsMatchConstants(t *testing.T) {
	data, err := os.ReadFile("../../../doc/agent/README.md")
	if err != nil {
		t.Fatal(err)
	}
	var documented []EventID
	for _, m := range regexp.MustCompile(`(?m)^\| (1\d{3}) \| \S`).FindAllSubmatch(data, -1) {
		n, _ := strconv.Atoi(string(m[1]))
		documented = append(documented, EventID(n))
	}
	if !slices.Equal(documented, EventIDs()) {
		t.Fatalf("README: %v\nconstants: %v", documented, EventIDs())
	}
}
