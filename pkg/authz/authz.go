// Package authz is the single decision point for privileged actions.
// Handlers ask Can/Require with a typed Action instead of reading
// user.IsSuperAdmin inline, so the grant model has one place to change
// (e.g. a future role system) and privileged surfaces stay greppable
// by Action name. Route-level gating stays in authmw (RequireSuperAdmin
// wraps the /admin tree); this package covers the per-action checks
// inside handlers that serve both tenant users and operators.
//
// Deliberately DB-free: a decision is a pure function of the resolved
// user and the action. The service-layer SQL guards (e.g. the guarded
// UPDATE in AuthService.SetImpersonation) stay as defence in depth.
package authz

import (
	"errors"
	"fmt"
	"slices"

	"thesada.app/app/pkg/service"
)

// Action names one privileged operation. Values are dotted slugs and
// double as the `action` column in the admin_audit table, so the authz
// vocabulary and the audit trail stay one taxonomy.
type Action string

// Cross-tenant actions surfaced by handlers that serve both tenant users
// and operators (the former inline IsSuperAdmin checks).
const (
	// DeviceReadCrossTenant reads a device outside the caller's effective tenant.
	DeviceReadCrossTenant Action = "device.read_cross_tenant"
	// SensorDeleteCrossTenant deletes sensor telemetry on a cross-tenant device.
	SensorDeleteCrossTenant Action = "sensor.delete_cross_tenant"
)

// Privileged admin mutations. Each successful mutation records an
// admin_audit row whose action is the Action value below.
const (
	ImpersonationSet      Action = "impersonation.set"
	ImpersonationClear    Action = "impersonation.clear"
	WaitlistConvert       Action = "waitlist.convert"
	WaitlistDelete        Action = "waitlist.delete"
	CertIssue             Action = "cert.issue"
	CertRevoke            Action = "cert.revoke"
	DeviceDelete          Action = "device.delete"
	DeviceReassign        Action = "device.reassign"
	DeviceSecretSet       Action = "device_secret.set"
	DeviceSecretClear     Action = "device_secret.clear"
	DeviceSecretClearNVS  Action = "device_secret.clear_nvs"
	DeviceSecretProvision Action = "device_secret.provision"
	TenantSecretSet       Action = "tenant_secret.set"
	TenantSecretClear     Action = "tenant_secret.clear"
	TenantSecretProvision Action = "tenant_secret.provision"
	OTADispatch           Action = "ota.dispatch"
	MQTTShellPublish      Action = "mqtt.shell_publish"
	MQTTShellSubscribe    Action = "mqtt.shell_subscribe"
	DeviceCommand         Action = "device.command"
	DeviceConfigWrite     Action = "device.config_write"
	TenantCreate          Action = "tenant.create"
	TenantDelete          Action = "tenant.delete"
	UserCreate            Action = "user.create"
	UserUpdate            Action = "user.update"
	UserToggleAdmin       Action = "user.toggle_admin"
	UserDelete            Action = "user.delete"
	UserSendReset         Action = "user.send_reset"
	UserClearSecondFactor Action = "user.clear_second_factor"
	RulesWorkspaceSave    Action = "rules.workspace_save"
	RuleTemplateSave      Action = "rule_template.save"
	RuleTemplateDelete    Action = "rule_template.delete"
	// Tenant rules editor (#2): an operator may act on any device, tenant
	// admins and device owners are checked in the web handler.
	RulesTenantSave Action = "rules.tenant_save"
	RulesTenantPush Action = "rules.tenant_push"
)

// ErrForbidden is returned by Require when the user may not perform the
// action. Callers translate it to their transport's denial (404 cloak on
// the web tree, 403 on the JSON API).
var ErrForbidden = errors.New("authz: forbidden")

// superAdminActions is the full grant table: today every known action is
// granted by the users.is_super_admin flag and nothing else. An action
// missing from this map is denied for everyone, so a typo'd or unregistered
// Action fails closed.
var superAdminActions = map[Action]bool{
	DeviceReadCrossTenant:   true,
	SensorDeleteCrossTenant: true,
	ImpersonationSet:        true,
	ImpersonationClear:      true,
	WaitlistConvert:         true,
	WaitlistDelete:          true,
	CertIssue:               true,
	CertRevoke:              true,
	DeviceDelete:            true,
	DeviceReassign:          true,
	DeviceSecretSet:         true,
	DeviceSecretClear:       true,
	DeviceSecretClearNVS:    true,
	DeviceSecretProvision:   true,
	TenantSecretSet:         true,
	TenantSecretClear:       true,
	TenantSecretProvision:   true,
	OTADispatch:             true,
	MQTTShellPublish:        true,
	MQTTShellSubscribe:      true,
	DeviceCommand:           true,
	DeviceConfigWrite:       true,
	TenantCreate:            true,
	TenantDelete:            true,
	UserCreate:              true,
	UserUpdate:              true,
	UserToggleAdmin:         true,
	UserDelete:              true,
	UserSendReset:           true,
	UserClearSecondFactor:   true,
	RulesWorkspaceSave:      true,
	RuleTemplateSave:        true,
	RuleTemplateDelete:      true,
	RulesTenantSave:         true,
	RulesTenantPush:         true,
}

// Actions returns every registered Action slug, sorted, for UIs that need
// the vocabulary (the /admin/audit action dropdown). Derived from the
// grant table so a new Action registered there shows up without a second
// list to maintain.
// out: sorted action slugs.
func Actions() []Action {
	out := make([]Action, 0, len(superAdminActions))
	for a := range superAdminActions {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// Can reports whether u may perform a. Nil-safe: an anonymous caller can
// do nothing, and an unknown action is denied for everyone.
// in: resolved user (nil = anonymous), action. out: allowed.
func Can(u *service.User, a Action) bool {
	if u == nil {
		return false
	}
	return superAdminActions[a] && u.IsSuperAdmin
}

// Require is Can as an error: nil when allowed, ErrForbidden (wrapped with
// the action for logs) when not.
// in: resolved user (nil = anonymous), action. out: nil or ErrForbidden.
func Require(u *service.User, a Action) error {
	if Can(u, a) {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrForbidden, a)
}
