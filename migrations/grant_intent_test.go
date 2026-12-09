package migrations

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// GrantIntent is what the migrations before the role split granted thesada_app on one object.
type GrantIntent struct {
	Sequence bool
	Privs    map[string]bool
}

var (
	tablePrivs    = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
	sequencePrivs = []string{"USAGE", "SELECT", "UPDATE"}

	grantStmt    = regexp.MustCompile(`(?is)\b(GRANT|REVOKE)\s+([^;]*?)\s+ON\s+(SEQUENCE\s+|TABLE\s+)?([^;]*?)\s+(?:TO|FROM)\s+([^;]*?)\s*;`)
	grantAppRole = regexp.MustCompile(`^thesada_app(?:_admin)?$`)
)

// Privileges lists the privileges an intent is checked on, in a fixed order.
func (g GrantIntent) Privileges() []string {
	if g.Sequence {
		return sequencePrivs
	}
	return tablePrivs
}

// appGrantIntent derives thesada_app's intended grants from files before before.
// Only objects a GRANT or REVOKE names for thesada_app or thesada_app_admin count,
// an object granted to thesada_app_admin alone means nothing for thesada_app.
func appGrantIntent(files map[string]string, before string) map[string]GrantIntent {
	names := make([]string, 0, len(files))
	for n := range files {
		if n < before {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	out := map[string]GrantIntent{}
	for _, n := range names {
		body := sqlLineComment.ReplaceAllString(files[n], "")
		for _, m := range grantStmt.FindAllStringSubmatch(body, -1) {
			verb, privs, seq, objs, roles := strings.ToUpper(m[1]), m[2], strings.EqualFold(strings.TrimSpace(m[3]), "SEQUENCE"), m[4], m[5]
			if !namedObjects(objs) {
				continue
			}
			app, appRole := false, false
			for _, r := range strings.Split(roles, ",") {
				r = strings.ToLower(strings.TrimSpace(r))
				appRole = appRole || grantAppRole.MatchString(r)
				app = app || r == "thesada_app"
			}
			if !appRole {
				continue
			}
			for _, o := range strings.Split(objs, ",") {
				o = tableName(strings.TrimSpace(o))
				g, ok := out[o]
				if !ok {
					g = GrantIntent{Sequence: seq, Privs: map[string]bool{}}
				}
				if app {
					for _, p := range expandPrivs(privs, g) {
						g.Privs[p] = verb == "GRANT"
					}
				}
				out[o] = g
			}
		}
	}
	return out
}

// namedObjects is false for ALL TABLES IN SCHEMA, DATABASE, SCHEMA and default-privilege targets.
func namedObjects(objs string) bool {
	f := strings.Fields(strings.ToUpper(objs))
	if len(f) == 0 {
		return false
	}
	switch f[0] {
	case "ALL", "DATABASE", "SCHEMA", "TABLES", "SEQUENCES", "FUNCTION", "FUNCTIONS":
		return false
	}
	return true
}

// expandPrivs turns a privilege list into names, ALL into every privilege of the kind.
func expandPrivs(privs string, g GrantIntent) []string {
	var out []string
	for _, p := range strings.Split(privs, ",") {
		p = strings.ToUpper(strings.Join(strings.Fields(p), " "))
		if p == "ALL" || p == "ALL PRIVILEGES" {
			return g.Privileges()
		}
		out = append(out, p)
	}
	return out
}

// GrantDrift lists object.privilege pairs where held differs from the intent.
// held maps object to the privileges thesada_app holds on it.
func GrantDrift(intent map[string]GrantIntent, held map[string]map[string]bool) []string {
	var out []string
	for o, g := range intent {
		for _, p := range g.Privileges() {
			if g.Privs[p] != held[o][p] {
				out = append(out, o+"."+p)
			}
		}
	}
	sort.Strings(out)
	return out
}

// appGrantIntentEmbedded is appGrantIntent over the embedded migrations before the role split.
func appGrantIntentEmbedded() (map[string]GrantIntent, error) {
	names, err := listMigrationFiles()
	if err != nil {
		return nil, err
	}
	files := map[string]string{}
	for _, n := range names {
		b, err := FS.ReadFile(n)
		if err != nil {
			return nil, err
		}
		files[n] = string(b)
	}
	return appGrantIntent(files, restateFile), nil
}

func TestAppGrantIntent_Fires(t *testing.T) {
	files := map[string]string{
		"0001_a.sql": `GRANT INSERT ON t TO thesada_app_admin,
			thesada_app;
			GRANT SELECT ON TABLE u TO thesada_app_admin;
			GRANT INSERT ON w TO thesada_app_mqtt;
			GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO thesada_app;
			-- GRANT ALL ON t TO thesada_app;
			GRANT USAGE, SELECT ON SEQUENCE s TO thesada_app;`,
		"0002_b.sql": `GRANT ALL ON v TO thesada_app; REVOKE UPDATE ON v FROM thesada_app;`,
		"0003_c.sql": `GRANT ALL ON t TO thesada_app;`,
	}
	got := appGrantIntent(files, "0003_c.sql")
	if _, ok := got["w"]; ok {
		t.Error("w is granted to the ingest role only, want it out of the intent")
	}
	full := map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true}
	held := map[string]map[string]bool{"t": full, "u": full, "v": full, "s": {"USAGE": true, "SELECT": true, "UPDATE": true}}
	want := []string{"s.UPDATE", "t.DELETE", "t.SELECT", "t.UPDATE", "u.DELETE", "u.INSERT", "u.SELECT", "u.UPDATE",
		"v.REFERENCES", "v.TRIGGER", "v.TRUNCATE", "v.UPDATE"}
	if d := GrantDrift(got, held); strings.Join(d, " ") != strings.Join(want, " ") {
		t.Errorf("drift = %v, want %v", d, want)
	}
}

// TestAppGrantIntent_Embedded pins the objects whose intent is narrower than full DML.
func TestAppGrantIntent_Embedded(t *testing.T) {
	got, err := appGrantIntentEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for o, want := range map[string]string{
		"device_enrollments":                   "",
		"device_cert_serial_tombstones":        "INSERT",
		"device_rule_workspace_history":        "INSERT SELECT",
		"alert_webhook_deliveries":             "INSERT SELECT",
		"totp_challenges":                      "DELETE INSERT SELECT",
		"passkey_ceremonies":                   "DELETE INSERT SELECT",
		"user_passkeys":                        "DELETE INSERT SELECT",
		"admin_audit":                          "",
		"device_rule_workspace_history_id_seq": "SELECT USAGE",
	} {
		g, ok := got[o]
		if !ok {
			t.Errorf("%s: not in the intent", o)
			continue
		}
		var have []string
		for p, on := range g.Privs {
			if on {
				have = append(have, p)
			}
		}
		sort.Strings(have)
		if strings.Join(have, " ") != want {
			t.Errorf("%s: intent %v, want %q", o, have, want)
		}
	}
}
