package cli

import "testing"

func TestVerboseFlag(t *testing.T) {
	for _, arg := range []string{"-verbose", "-Verbose", "--verbose", "-v"} {
		if v, err := verboseFlag([]string{arg}); err != nil || !v {
			t.Errorf("%s: v=%v err=%v", arg, v, err)
		}
	}
	if v, err := verboseFlag(nil); err != nil || v {
		t.Errorf("no argument: v=%v err=%v", v, err)
	}
	if _, err := verboseFlag([]string{"-force"}); err == nil {
		t.Error("an unknown argument is accepted")
	}
}
