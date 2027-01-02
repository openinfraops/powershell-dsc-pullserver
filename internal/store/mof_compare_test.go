package store

import (
	"database/sql"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/openinfraops/powershell-dsc-pullserver/v2/internal/service"
)

// compiledMOF is a MOF as Windows PowerShell writes it (UTF-16, CRLF).
func compiledMOF(date, contents string) []byte {
	text := strings.ReplaceAll(`/*
@TargetNode='srv'
@GeneratedBy=svc
@GenerationDate=`+date+`
@GenerationHost=PULL
*/

instance of MSFT_FileDirectoryConfiguration as $f
{
 ResourceID = "[File]f";
 Contents = "`+contents+`";
};

instance of OMI_ConfigurationDocument
{
 Version="2.0.0";
 GenerationDate="`+date+`";
 GenerationHost="PULL";
 Name="srv";
};
`, "\n", "\r\n")
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(text)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func TestSameCompiledMOF(t *testing.T) {
	const d1, d2 = "12/26/2026 18:00:00", "12/27/2026 09:30:00"
	utf8 := func(date string) []byte { return []byte(decodeMOF(compiledMOF(date, "x"))) }
	property := func(date string) []byte {
		return []byte("instance of My_Resource\n{\n GenerationDate=\"" + date + "\";\n};\ninstance of OMI_ConfigurationDocument\n{\n};\n")
	}
	for name, c := range map[string]struct {
		a, b []byte
		same bool
	}{
		"only the date, UTF-16":     {compiledMOF(d1, "x"), compiledMOF(d2, "x"), true},
		"only the date, UTF-8":      {utf8(d1), utf8(d2), true},
		"another content":           {compiledMOF(d1, "x"), compiledMOF(d2, "y"), false},
		"a date in the content":     {compiledMOF(d1, "@GenerationDate=1"), compiledMOF(d1, "@GenerationDate=2"), false},
		"a property with that name": {property(d1), property(d2), false},
		"truncated":                 {compiledMOF(d1, "x")[:41], compiledMOF(d1, "x")[:43], false},
		"empty":                     {nil, compiledMOF(d1, "x"), false},
	} {
		if got := sameCompiledMOF(c.a, c.b); got != c.same {
			t.Errorf("%s: same = %v, want %v", name, got, c.same)
		}
	}
}

// A sync that changes nothing for a failed node must not hide its failure: its ring
// would open and give the failing version to the other nodes.
func TestSyncKeepsAnAutomaticFreeze(t *testing.T) {
	db, _, _ := ringLab(t, "automatic")
	labNode(t, db, "r3", "rec", "", "pending_apply")
	sync := func(date, r3, other string) int {
		t.Helper()
		n, err := ImportCompiledConfigurationsAndAssign(db, []service.CompiledConfiguration{
			{Name: "node-r1", Data: compiledMOF(date, "r1")},
			{Name: "node-r3", Data: compiledMOF(date, r3)},
			{Name: "other", Data: compiledMOF(date, other)},
		}, map[string]string{"node-r1": "r1", "node-r3": "r3"})
		if err != nil {
			t.Fatal(err)
		}
		tick(t, db)
		return n
	}
	sync("1", "bad", "a")
	ck := currentChecksumForConfig(db, "node-r3")
	if err := SetAgentServedConfig(db, "sqlite", "r3", "node-r3", ck); err != nil {
		t.Fatal(err)
	}
	mustExecStore(t, db, `UPDATE agents SET state = 'Failure', has_error_last_report = 1, config_apply_state = 'failed' WHERE agent_id = 'r3'`)
	tick(t, db)
	wantServed(t, db, "r1", false)

	// A commit for something else, compiled another day.
	if n := sync("2", "bad", "b"); n != 1 {
		t.Fatalf("%d configurations changed, want only the other one", n)
	}
	wantServed(t, db, "r1", false)
	wantServed(t, db, "r3", true) // it may still try again
	if n := countOf(t, db, `SELECT COUNT(*) FROM agents WHERE agent_id = 'r3' AND state = 'Failure' AND config_apply_state = 'failed'`); n != 1 {
		t.Fatal("the failure of the node was cleared")
	}

	// The correction opens the ring.
	if n := sync("3", "good", "b"); n != 1 {
		t.Fatalf("%d configurations changed, want the correction", n)
	}
	wantServed(t, db, "r1", true)
	wantServed(t, db, "r3", true)
}

// A node that gets other configurations changes its ring, even when no MOF is new.
func TestSyncLinkChangeOutdatesTheGates(t *testing.T) {
	db, _, _ := ringLab(t, "automatic")
	cfg := []service.CompiledConfiguration{{Name: "cfg", Data: []byte("v1")}}
	link := map[string]string{"cfg": "r1"}
	mustExecStore(t, db, `INSERT INTO agent_configurations (agent_id, configuration_name) VALUES ('r1', 'extra')`)
	before := currentConfigRevision(db)
	for i, want := range []int64{before + 1, before + 1} { // the link is removed, then nothing
		if _, err := ImportCompiledConfigurationsAndAssign(db, cfg, link); err != nil {
			t.Fatal(err)
		}
		if got := currentConfigRevision(db); got != want {
			t.Fatalf("import %d: revision %d, want %d", i+1, got, want)
		}
	}
}

func TestAgentConfigNameInsideATransaction(t *testing.T) {
	checkConfigNameInTx(t, "sqlite")
}

// On SQL Server a second connection waits for the row that the transaction wrote.
func TestMSSQL_AgentConfigNameInsideATransaction(t *testing.T) {
	checkConfigNameInTx(t, "mssql")
}

func checkConfigNameInTx(t *testing.T, engine string) {
	t.Helper()
	var db *sql.DB
	if engine == "mssql" {
		host, port, user, pass := mssqlTestConfig(t)
		db = mssqlFreshTestDB(t, user, pass, host, port)
	} else {
		db = openMigratedSQLite(t)
	}
	if _, err := db.Exec(`INSERT INTO agents (agent_id, node_name, state) VALUES ('n1', 'SRV1', 'OK')`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE agents SET state = 'Success' WHERE agent_id = 'n1'`); err != nil {
		t.Fatal(err)
	}
	if got := AgentConfigNameTx(tx, "n1"); got != "SRV1" {
		t.Fatalf("configuration name = %q, want the node name", got)
	}
}
