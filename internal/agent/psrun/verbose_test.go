package psrun

import "testing"

func TestWithoutVerbose(t *testing.T) {
	got := string(withoutVerbose([]byte("VERBOSE: a\r\nreal error\r\nVERBOSE: b\r\n")))
	if got != "real error\r\n" {
		t.Fatalf("got %q", got)
	}
}
