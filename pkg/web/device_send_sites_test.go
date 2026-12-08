package web

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// deviceSendSites is every function in this package that talks to the broker
// (an <x>.mqtt.<Method> call, or <x>.mqtt handed to a helper), with the
// admin_audit action that records it or
// why it needs none. TestDeviceSendSitesAreAudited forces that decision for a
// new site; it does not prove the row is written. That is checked by
// TestAdminAuditTrail, TestAdminMqttShell and the service audit tests.
var deviceSendSites = map[string]string{
	"runCLICmd":                  "device.command, written at enqueue in handleAdminDeviceConfigCmd",
	"runCLIWriteThen":            "device.config_write, written at enqueue in handleAdminDeviceConfigWrite (sends via stagedWrite), or the rules push write",
	"handleAdminMqttWS":          "mqtt.shell_publish / mqtt.shell_subscribe, one row per session",
	"handleAdminDeviceDelete":    "device.delete",
	"cascadeDeleteOne":           "device.delete (bulk)",
	"preemptiveCertClear":        "step of device.delete / cert.revoke",
	"bulkOTACheck":               "ota.dispatch",
	"handleAdminDevicePairIssue": "cert.issue",
	"pushCertPart":               "step of cert.issue",
	"runCLI":                     "step of cert.issue",
	"pushSecret":                 "device_secret.provision / tenant_secret.provision / step of cert.issue",
	"writeDeviceDynsec":          "broker ACL, step of cert.issue or a claim (device_enrollments row)",
	"deleteDynsecIdentity":       "broker ACL, step of cert.revoke / device.delete / a re-provision",
	"ownerCertClear":             "cert.revoke",
	"secretState":                "read only (secret.info presence)",
	"recoveryPath":               "read only (dynsec client state)",
	"runRulePush":                "rules.tenant_push, written by auditRulePush pending before the send and again once the push ended (staged write, then lua.reload)",
	"runConfigLoad":              "device.command (config.load), written at enqueue in handleAdminDeviceConfigLoad",
	"clearOnDevice":              "device_secret.clear_nvs, written by handleAdminDeviceSecretsClearDevice",
}

func TestDeviceSendSitesAreAudited(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
					if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "mqtt" {
						found[fd.Name.Name] = true
					}
				}
				for _, a := range c.Args {
					if sel, ok := a.(*ast.SelectorExpr); ok && sel.Sel.Name == "mqtt" {
						found[fd.Name.Name] = true
					}
				}
				return true
			})
		}
	}
	if len(found) == 0 {
		t.Fatal("no broker calls found; the parser no longer matches the code")
	}
	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, ok := deviceSendSites[n]; !ok {
			t.Errorf("%s talks to the broker but is not in deviceSendSites: audit it, then list it", n)
		}
	}
	for n := range deviceSendSites {
		if !found[n] {
			t.Errorf("deviceSendSites lists %s, which no longer talks to the broker", n)
		}
	}
}

// TestCLISendForPassesFirmwareFloor keeps the payload form tied to the device:
// firmware below the floor runs an envelope as a literal argument.
func TestCLISendForPassesFirmwareFloor(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "CLISendFor" {
				return true
			}
			calls++
			ok = false
			if len(c.Args) > 1 {
				if arg, isCall := c.Args[1].(*ast.CallExpr); isCall {
					if fn, isSel := arg.Fun.(*ast.SelectorExpr); isSel {
						pkg, isIdent := fn.X.(*ast.Ident)
						ok = isIdent && pkg.Name == "service" && fn.Sel.Name == "FirmwareMeetsFloor"
					}
				}
			}
			if !ok {
				t.Errorf("%s: CLISendFor must pass service.FirmwareMeetsFloor(device.FirmwareVersion) as enveloped", fset.Position(c.Pos()))
			}
			return true
		})
	}
	if calls == 0 {
		t.Fatal("no CLISendFor calls found; the parser no longer matches the code")
	}
}

// rawPublishSites may call mqtt.PublishRaw. Every other send to a device goes
// through a pkg/mqtt CLI call that holds the per-device lock. The MQTT shell
// publishes verbatim to any topic under the tenant tree.
var rawPublishSites = map[string]bool{"handleAdminMqttWS": true}

func TestDeviceSendsHoldTheCLILock(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "PublishRaw" {
					return true
				}
				if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "mqtt" {
					seen++
					if !rawPublishSites[fd.Name.Name] {
						t.Errorf("%s (%s) calls mqtt.PublishRaw: send CLI commands with CLISend or CLIRequest", fd.Name.Name, path)
					}
				}
				return true
			})
		}
	}
	if seen == 0 {
		t.Fatal("no mqtt.PublishRaw call found, the parser no longer matches the code")
	}
}
