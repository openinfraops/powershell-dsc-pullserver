package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// compiledMOF is what the DSC compiler writes: a module in each resource, in any order.
const compiledMOF = `/*
@TargetNode='NODE1'
*/
instance of cChocoInstaller as $r1
{
ResourceID = "[cChocoInstaller]I";
 ModuleName = "cChoco";
 SourceInfo = "::4::9::cChocoInstaller";
 ModuleVersion = "2.6.0.0";
};

instance of cChocoPackageInstall as $r2
{
ModuleVersion = "2.6.0.0";
 Names = {
    "git"
};
 ModuleName = "cChoco";
};

instance of MSFT_FileDirectoryConfiguration as $r3
{
 ModuleName = "PsDesiredStateConfiguration";
ModuleVersion = "1.0";
};

instance of xWeb as $r4
{
 ModuleName = "xWebAdministration";
 ModuleVersion = "3.3.0";
};

instance of OMI_ConfigurationDocument
{
 Version="2.0.0";
};
`

func utf16LE(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// TestRunInstallsModules: the modules of a compiled MOF, in UTF-8 or UTF-16, are installed
// before the apply: each once, without the one of Windows and those already there.
func TestRunInstallsModules(t *testing.T) {
	for name, mof := range map[string][]byte{"utf-8": []byte(compiledMOF), "utf-16": utf16LE(compiledMOF)} {
		for _, c := range []struct {
			present   []string
			overwrite bool
			want      []string
		}{
			{nil, false, []string{"cChoco 2.6.0.0", "xWebAdministration 3.3.0"}},
			{[]string{"cChoco 2.6.0.0", "xWebAdministration 3.2.0"}, false, []string{"xWebAdministration 3.3.0"}},
			{[]string{"cChoco 2.6.0.0"}, true, []string{"cChoco 2.6.0.0", "xWebAdministration 3.3.0"}},
		} {
			e, script, _ := newTestEngine(t, &fakePuller{action: testActionApply(), mof: mof, moduleZip: []byte("PK")})
			mods := &fakeModules{present: c.present}
			e.Modules, e.Config.Policy.AllowModuleOverwrite = mods, c.overwrite
			if err := e.Run(context.Background()); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var got []string
			for _, m := range mods.installed {
				got = append(got, m.Name+" "+m.Version)
			}
			if !slices.Equal(got, c.want) || script.applyCount != 1 {
				t.Errorf("%s, present %q: installed %q, want %q (applies: %d)", name, c.present, got, c.want, script.applyCount)
			}
		}
	}
}

// TestModuleDirectoryOutsideModulePath: nothing is downloaded or applied, and the report
// says what to correct. A configuration whose modules are all present is not concerned.
func TestModuleDirectoryOutsideModulePath(t *testing.T) {
	pull := &fakePuller{action: testActionApply(), mof: []byte(compiledMOF)}
	e, script, _ := newTestEngine(t, pull)
	mods := &fakeModules{ready: errors.New("X is not in the PSModulePath of the machine, add it")}
	e.Modules = mods
	if err := e.Run(context.Background()); err == nil {
		t.Fatal("Run must fail")
	}
	if len(mods.installed) != 0 || script.applyCount != 0 {
		t.Fatalf("installed %v, applies %d, want none", mods.installed, script.applyCount)
	}
	if rep := strings.Join(pull.report.Errors, " "); !strings.Contains(rep, "module cChoco 2.6.0.0") || !strings.Contains(rep, "PSModulePath") {
		t.Fatalf("report errors = %s", rep)
	}
	mods.present = []string{"cChoco 2.6.0.0", "xWebAdministration 3.3.0"}
	if err := e.Run(context.Background()); err != nil || script.applyCount != 1 {
		t.Fatalf("with every module present: %v, applies %d", err, script.applyCount)
	}
}
