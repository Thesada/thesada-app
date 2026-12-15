//go:build integration

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/mqtt/mqtttest"
	"thesada.app/app/pkg/rulesgen"
	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
)

// testRuleFields is one valid tenant rule block.
func testRuleFields() map[string]any {
	return map[string]any{"METRIC": "temperature", "SENSOR": "Outdoor", "OP": "below", "VALUE": 2,
		"SUSTAIN_N": 5, "SUSTAIN_MIN": 5, "MSG": "Freeze risk", "CODE": "freeze", "COOLDOWN_MIN": 15}
}

// tenantRulesJSON wraps rule fields in a workspace and the request body.
func tenantRulesJSON(t *testing.T, rules ...map[string]any) []byte {
	t.Helper()
	var chain map[string]any
	for i := len(rules) - 1; i >= 0; i-- {
		b := map[string]any{"type": rulesgen.RuleBlock, "fields": rules[i]}
		if chain != nil {
			b["next"] = map[string]any{"block": chain}
		}
		chain = b
	}
	root := map[string]any{"type": rulesgen.RootBlock}
	if chain != nil {
		root["inputs"] = map[string]any{"RULES": map[string]any{"block": chain}}
	}
	ws, _ := json.Marshal(map[string]any{"blocks": map[string]any{"blocks": []any{root}}})
	body, _ := json.Marshal(map[string]string{"workspace_json": string(ws)})
	return body
}

// tenantSession makes a tenant A user and a session for it.
func tenantSession(t *testing.T, f crossTenantFixture, email string, admin bool) (uuid.UUID, *http.Cookie) {
	t.Helper()
	u, err := f.env.Services.Auth.CreateUser(ctTenantA, email, email, admin)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.env.Services.Auth.CreateSession(ctTenantA, u.ID, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return u.ID, &http.Cookie{Name: authmw.CookieName, Value: tok}
}

// TestDeviceRules_RolesSaveAndRefusals: a plain tenant user only views, the
// owner and a tenant admin save, a foreign block is refused, and an
// operator-owned slot is neither shown nor overwritten.
func TestDeviceRules_RolesSaveAndRefusals(t *testing.T) {
	t.Parallel()
	f := seedCrossTenant(t)
	dev := "/devices/" + f.device.String()
	_, viewer := tenantSession(t, f, "viewer@ct-a.test", false)
	_, admin := tenantSession(t, f, "admin@ct-a.test", true)
	rows := `SELECT count(*) FROM device_rule_workspace_history WHERE device_pk = $1`
	body := tenantRulesJSON(t, testRuleFields())

	page := getAs(f.srv, dev+"/rules", viewer)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "View only") || strings.Contains(page.Body.String(), `id="btn-save"`) {
		t.Fatalf("viewer page: status %d, want a view-only editor", page.Code)
	}
	if rec := postPasskeyJSON(t, f.srv, dev+"/rules/preview", body, viewer); rec.Code != http.StatusOK {
		t.Fatalf("viewer preview: status %d", rec.Code)
	}
	for _, path := range []string{"/rules/workspace", "/rules/push"} {
		if rec := postPasskeyJSON(t, f.srv, dev+path, body, viewer); rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s: status %d, want 403", path, rec.Code)
		}
	}
	if f.count(t, rows, f.device) != 0 {
		t.Fatal("viewer stored rules")
	}

	if rec := postPasskeyJSON(t, f.srv, dev+"/rules/workspace", body, admin); rec.Code != http.StatusOK {
		t.Fatalf("tenant admin save: status %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPasskeyJSON(t, f.srv, dev+"/rules/workspace", body, f.owner); rec.Code != http.StatusOK {
		t.Fatalf("owner save: status %d %s", rec.Code, rec.Body.String())
	}
	ws, err := f.env.Services.RuleWorkspaces.Latest(context.Background(), ctTenantA, f.device, service.DefaultRuleSlot)
	if err != nil || ws == nil || ws.Source != "tenant" || !strings.Contains(ws.LuaContent, `"freeze:1"`) {
		t.Fatalf("saved workspace = %+v err = %v, want tenant source and generated Lua", ws, err)
	}
	if n := f.count(t, `SELECT count(*) FROM admin_audit WHERE action = 'rules.tenant_save'`); n != 2 {
		t.Fatalf("audit rows = %d, want 2", n)
	}

	foreign := []byte(`{"workspace_json":"{\"blocks\":{\"blocks\":[{\"type\":\"lua_raw\"}]}}"}`)
	before := f.count(t, rows, f.device)
	if rec := postPasskeyJSON(t, f.srv, dev+"/rules/workspace", foreign, f.owner); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "unsupported block") {
		t.Fatalf("foreign block: status %d body %q, want 400", rec.Code, rec.Body.String())
	}
	if f.count(t, rows, f.device) != before {
		t.Fatal("a refused workspace was stored")
	}

	const opCanary = "operator-only-canary"
	if _, err := f.env.Services.RuleWorkspaces.Save(context.Background(), ctTenantA, f.device, service.DefaultRuleSlot,
		`{"canary":"`+opCanary+`"}`, "-- "+opCanary, "editor", nil); err != nil {
		t.Fatal(err)
	}
	got := getAs(f.srv, dev+"/rules/workspace", f.owner)
	if !strings.Contains(got.Body.String(), `"managed":true`) || strings.Contains(got.Body.String(), opCanary) {
		t.Fatalf("managed workspace leaked or not flagged: %s", got.Body.String())
	}
	for _, path := range []string{"/rules/workspace", "/rules/push"} {
		if rec := postPasskeyJSON(t, f.srv, dev+path, body, f.owner); rec.Code != http.StatusConflict {
			t.Errorf("owner %s on an operator slot: status %d, want 409", path, rec.Code)
		}
	}
}

// TestDeviceRules_PushWritesServerLuaAndReloads drives the push body over a
// real broker: the device gets the Lua the server generated, then lua.reload.
func TestDeviceRules_PushWritesServerLuaAndReloads(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	broker := mqtttest.StartMosquitto(t)
	s := startWebBrokerServer(t, env, broker)
	s.rulePushes = newRequestStore[*rulePushResult](time.Minute, t.Context().Done())

	const tenant = "rulespush"
	env.SeedTenant(t, tenant)
	prefix := "thesada/" + tenant + "/dev1"
	ctx := context.Background()
	pk, err := env.Services.Devices.Upsert(tenant, "dev1", "", "", "", prefix)
	if err != nil {
		t.Fatal(err)
	}
	device, err := env.Services.Devices.GetByIDAny(ctx, pk)
	if err != nil || device == nil {
		t.Fatalf("device: %v", err)
	}
	fd := mqtttest.NewFakeDevice(t, broker, prefix)
	dfs := serveDeviceFS(fd, map[string]string{})
	fd.Handle("lua.reload", func(string, []byte) []mqtttest.Response {
		return []mqtttest.Response{{OK: true, Output: []string{"Lua reloaded"}}}
	})

	var body struct {
		WorkspaceJSON string `json:"workspace_json"`
	}
	_ = json.Unmarshal(tenantRulesJSON(t, testRuleFields()), &body)
	rules, err := rulesgen.Parse(body.WorkspaceJSON)
	if err != nil {
		t.Fatal(err)
	}
	lua := rulesgen.Generate(rules)

	id := s.rulePushes.enqueue()
	claim, ok := s.claimDeviceWrite(device.ID, time.Minute)
	if !ok {
		t.Fatal("claim")
	}
	s.runRulePush(ctx, id, claim, device, prefix, lua, "sha", uuid.New())

	e := s.rulePushes.get(id)
	if e == nil || e.Status != reqStatusDone || e.Response == nil || !e.Response.Written || !e.Response.Reloaded {
		t.Fatalf("push entry = %+v, want written and reloaded", e)
	}
	if got, _ := dfs.file("/scripts/rules.lua"); got != lua {
		t.Fatalf("device rules.lua holds %d bytes, want the %d generated", len(got), len(lua))
	}
	if n := fd.Calls("lua.reload"); n != 1 {
		t.Fatalf("lua.reload calls = %d, want 1", n)
	}

	fd.Handle("lua.reload", func(string, []byte) []mqtttest.Response {
		return []mqtttest.Response{{OK: false, Output: []string{"rules.lua:3: syntax error"}}}
	})
	id = s.rulePushes.enqueue()
	claim, _ = s.claimDeviceWrite(device.ID, time.Minute)
	s.runRulePush(ctx, id, claim, device, prefix, lua, "sha", uuid.New())
	if e := s.rulePushes.get(id); e == nil || e.Status != reqStatusError || !strings.Contains(e.ErrorMsg, "syntax error") {
		t.Fatalf("failed reload entry = %+v, want the device error", e)
	}
}

// TestDeviceRules_OperatorHandoverNeedsRules: an operator saving an empty
// workspace over a managed slot is refused and the operator's script stays,
// so a later push cannot replace it with no rules. A real rule hands it over.
func TestDeviceRules_OperatorHandoverNeedsRules(t *testing.T) {
	t.Parallel()
	f := seedCrossTenant(t)
	dev := "/devices/" + f.device.String()
	ctx := context.Background()
	opID, op := tenantSession(t, f, "op@ct-a.test", false)
	if _, err := f.env.Super.Exec(ctx, `UPDATE users SET is_super_admin = true WHERE id = $1`, opID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.Services.RuleWorkspaces.Save(ctx, ctTenantA, f.device, service.DefaultRuleSlot,
		`{"op":true}`, "-- operator rules", "editor", nil); err != nil {
		t.Fatal(err)
	}
	loose, _ := json.Marshal(map[string]string{"workspace_json": `{"blocks":{"blocks":[{"type":"` + rulesgen.RuleBlock + `"}]}}`})
	for name, body := range map[string][]byte{"empty root": tenantRulesJSON(t), "loose rule": loose} {
		if rec := postPasskeyJSON(t, f.srv, dev+"/rules/workspace", body, op); rec.Code != http.StatusConflict {
			t.Errorf("%s handover: status %d %s, want 409", name, rec.Code, rec.Body.String())
		}
		ws, err := f.env.Services.RuleWorkspaces.Latest(ctx, ctTenantA, f.device, service.DefaultRuleSlot)
		if err != nil || ws == nil || ws.Source != "editor" || ws.LuaContent != "-- operator rules" {
			t.Fatalf("%s handover replaced the operator script: %+v err = %v", name, ws, err)
		}
	}
	if rec := postPasskeyJSON(t, f.srv, dev+"/rules/workspace", tenantRulesJSON(t, testRuleFields()), op); rec.Code != http.StatusOK {
		t.Fatalf("handover with a rule: status %d %s", rec.Code, rec.Body.String())
	}
	ws, err := f.env.Services.RuleWorkspaces.Latest(ctx, ctTenantA, f.device, service.DefaultRuleSlot)
	if err != nil || ws == nil || ws.Source != "tenant" {
		t.Fatalf("handover did not land: %+v err = %v", ws, err)
	}
}

// TestDeviceRules_PushHandlerHoldsTheClaimAndAuditsBeforeAndAfter drives push
// through the handler: the write claim holds through lua.reload, a pending audit
// row is there before the first device write, a second row with the same push
// id names how the push ended, and a finished push reads the same on every poll.
func TestDeviceRules_PushHandlerHoldsTheClaimAndAuditsBeforeAndAfter(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	broker := mqtttest.StartMosquitto(t)
	bs := startWebBrokerServer(t, env, broker)
	s := New(bs.cfg, env.Services, nil, bs.mqtt, nil, nil)
	ctx := context.Background()

	const tenant = "rulespush-h"
	env.SeedTenant(t, tenant)
	prefix := "thesada/" + tenant + "/dev1"
	pk, err := env.Services.Devices.Upsert(tenant, "dev1", "", service.MinFirmwareVersion, "", prefix)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := env.Services.Auth.CreateUser(tenant, "admin@push.test", "admin", true)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := env.Services.Auth.CreateSession(tenant, admin.ID, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: authmw.CookieName, Value: tok}
	fd := mqtttest.NewFakeDevice(t, broker, prefix)
	dfs := serveDeviceFS(fd, map[string]string{})
	// pushRows reads every push audit detail, oldest first. It runs on broker goroutines too.
	pushRows := func() []map[string]any {
		rows, err := env.Super.Query(ctx, `SELECT detail FROM admin_audit WHERE action = 'rules.tenant_push' ORDER BY id`)
		if err != nil {
			t.Error(err)
			return nil
		}
		defer rows.Close()
		var out []map[string]any
		for rows.Next() {
			var raw []byte
			var d map[string]any
			if err := rows.Scan(&raw); err != nil {
				t.Error(err)
				return nil
			}
			if err := json.Unmarshal(raw, &d); err != nil {
				t.Error(err)
				return nil
			}
			out = append(out, d)
		}
		return out
	}
	var atWrite, atReload []map[string]any
	wrote := false
	fd.Handle("fs.write", func(_ string, raw []byte) []mqtttest.Response {
		if !wrote {
			wrote, atWrite = true, pushRows()
		}
		path, content, _ := strings.Cut(string(raw), "\n")
		dfs.mu.Lock()
		dfs.files[path] = content
		dfs.mu.Unlock()
		return mqtttest.OK(fmt.Sprintf("Wrote %d bytes to %s", len(content), path))
	})
	var claimedDuringReload bool
	fd.Handle("lua.reload", func(string, []byte) []mqtttest.Response {
		if c, ok := s.claimDeviceWrite(pk, time.Minute); ok {
			claimedDuringReload = true
			s.releaseDeviceWrite(pk, c)
		}
		atReload = pushRows()
		return []mqtttest.Response{{OK: true, Output: []string{"Lua reloaded"}}}
	})

	dev := "/devices/" + pk.String()
	if rec := postPasskeyJSON(t, s, dev+"/rules/workspace", tenantRulesJSON(t, testRuleFields()), session); rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body.String())
	}
	held, ok := s.claimDeviceWrite(pk, time.Minute)
	if !ok {
		t.Fatal("claim")
	}
	if busy := postPasskeyJSON(t, s, dev+"/rules/push", []byte(`{}`), session); busy.Code != http.StatusConflict {
		t.Fatalf("push on a claimed device = %d %s, want 409", busy.Code, busy.Body.String())
	}
	if rows := pushRows(); len(rows) != 0 {
		t.Fatalf("a refused push left audit rows %v", rows)
	}
	s.releaseDeviceWrite(pk, held)

	push := postPasskeyJSON(t, s, dev+"/rules/push", []byte(`{}`), session)
	if push.Code != http.StatusOK {
		t.Fatalf("push = %d %s", push.Code, push.Body.String())
	}
	var started struct {
		ID string `json:"request_id"`
	}
	_ = json.Unmarshal(push.Body.Bytes(), &started)
	poll := func() map[string]any {
		var out map[string]any
		_ = json.Unmarshal(getAs(s, dev+"/rules/push/result?id="+started.ID, session).Body.Bytes(), &out)
		return out
	}
	deadline := time.Now().Add(30 * time.Second)
	res := poll()
	for res["status"] == "pending" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		res = poll()
	}
	if res["status"] != "done" {
		t.Fatalf("push result = %v, want done", res)
	}
	if again := poll(); again["status"] != "done" {
		t.Fatalf("second read of a finished push = %v, want done again", again)
	}
	if claimedDuringReload {
		t.Fatal("another write could claim the device while lua.reload ran")
	}
	if len(atWrite) != 1 || atWrite[0]["status"] != "pending" || atWrite[0]["push_id"] != started.ID ||
		atWrite[0]["sha256"] == nil {
		t.Fatalf("push audit rows at the first device write = %v, want one pending row for push %s", atWrite, started.ID)
	}
	if len(atReload) != 1 || atReload[0]["status"] != "pending" {
		t.Fatalf("push audit rows during lua.reload = %v, want only the pending row", atReload)
	}
	// The result row is written just after the entry turns done.
	rows := pushRows()
	for len(rows) < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		rows = pushRows()
	}
	if len(rows) != 2 {
		t.Fatalf("push audit rows = %v, want the pending row and the result row", rows)
	}
	if end := rows[1]; end["status"] != "done" || end["reloaded"] != true || end["push_id"] != started.ID {
		t.Fatalf("push result audit detail = %v, want status done and reloaded for push %s", end, started.ID)
	}
	if other := getAs(s, "/devices/"+uuid.New().String()+"/rules/push/result?id="+started.ID, session); other.Code == http.StatusOK &&
		strings.Contains(other.Body.String(), `"done"`) {
		t.Fatal("a push result read on another device")
	}
}
