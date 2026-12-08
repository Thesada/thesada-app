package migrations

import (
	"regexp"
	"strings"
	"testing"
)

// restateFile re-applies every earlier REVOKE after its blanket grants.
const restateFile = "0051_migrate_role.sql"

var sqlRevoke = regexp.MustCompile(`(?is)\bREVOKE\s+[^;]*?\bFROM\s+[^;]*\bthesada_app(?:_admin)?\b[^;]*;`)

// revokes returns each REVOKE from an app role in body, whitespace collapsed.
func revokes(body string) []string {
	body = sqlLineComment.ReplaceAllString(body, "")
	matches := sqlRevoke.FindAllString(body, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, strings.Join(strings.Fields(m), " "))
	}
	return out
}

func TestRevokes_Fires(t *testing.T) {
	got := revokes("GRANT x TO thesada_app;\nREVOKE UPDATE ON t\n  FROM thesada_app; -- REVOKE ALL ON u FROM thesada_app;\n")
	if len(got) != 1 || got[0] != "REVOKE UPDATE ON t FROM thesada_app;" {
		t.Fatalf("revokes = %q, want the one uncommented REVOKE", got)
	}
}

// TestMigrations_RevokesRestatedByMigrateRole fails on a REVOKE before 0051
// that 0051 does not restate: its blanket grant would undo it.
func TestMigrations_RevokesRestatedByMigrateRole(t *testing.T) {
	files, err := listMigrationFiles()
	if err != nil {
		t.Fatal(err)
	}
	body, err := FS.ReadFile(restateFile)
	if err != nil {
		t.Fatal(err)
	}
	restated := map[string]bool{}
	for _, r := range revokes(string(body)) {
		restated[r] = true
	}
	var seen int
	for _, name := range files {
		if name >= restateFile {
			break
		}
		b, err := FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range revokes(string(b)) {
			seen++
			if !restated[r] {
				t.Errorf("%s: %q is not restated in %s", name, r, restateFile)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no REVOKE found before 0051, the scan is broken")
	}
}
