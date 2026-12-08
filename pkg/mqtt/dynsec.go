// Dynamic-security plugin client. Drives the Mosquitto dynsec
// control API (publish JSON commands to $CONTROL/dynamic-security/v1, read
// replies from the matching /response topic) so thesada-app can provision
// per-device clients + per-CN roles at pair time without SSHing into the
// broker host. The broker is assumed to be running the dynsec plugin with
// an "admin" role that allows pub/sub on the control topic tree; the app
// connects as the thesada-app dynsec client with the app-control role.
package mqtt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"
)

const (
	dynsecCommandTopic  = "$CONTROL/dynamic-security/v1"
	dynsecResponseTopic = "$CONTROL/dynamic-security/v1/response"
)

// DynsecACL is one ACL entry attached to a role. Allow=false encodes an
// explicit deny, which takes precedence over any allow on the same topic.
type DynsecACL struct {
	ACLType string `json:"acltype"`
	Topic   string `json:"topic"`
	Allow   bool   `json:"allow"`
}

// DynsecRole is the embedded role reference on a client - only the name
// is required; the role itself is defined separately.
type DynsecRole struct {
	Rolename string `json:"rolename"`
}

// dynsecCommand is the envelope sent on the control topic. CorrelationData
// is echoed back in the matching response so we can demultiplex concurrent
// calls - we use a process-global counter.
type dynsecCommand struct {
	Command         string       `json:"command"`
	Username        string       `json:"username,omitempty"`
	Password        string       `json:"password,omitempty"`
	Clientid        string       `json:"clientid,omitempty"`
	Rolename        string       `json:"rolename,omitempty"`
	Roles           []DynsecRole `json:"roles,omitempty"`
	ACLs            []DynsecACL  `json:"acls,omitempty"`
	TextName        string       `json:"textname,omitempty"`
	TextDescription string       `json:"textdescription,omitempty"`
	CorrelationData string       `json:"correlationData,omitempty"`
}

// dynsecEnvelope wraps a batch. Mosquitto accepts multiple commands but we
// send one at a time to keep error handling simple.
type dynsecEnvelope struct {
	Commands []dynsecCommand `json:"commands"`
}

// dynsecResponseItem mirrors the per-command reply. Error is empty on
// success. Data carries listClients/listRoles output when applicable.
type dynsecResponseItem struct {
	Command         string          `json:"command"`
	Error           string          `json:"error,omitempty"`
	CorrelationData string          `json:"correlationData,omitempty"`
	Data            json.RawMessage `json:"data,omitempty"`
}

type dynsecResponseEnvelope struct {
	Responses []dynsecResponseItem `json:"responses"`
}

// dynsecSeq generates correlation IDs across concurrent callers on the
// same *Client. Reset is fine on process restart - no persistence needed.
var dynsecSeq atomic.Uint64

// sendDynsec publishes one dynsec command and waits for the matching
// response. Returns the response data or an error (broker-side error
// strings are returned verbatim so callers can distinguish "already
// exists" from real failures). ctx bounds the total wait; 5 s is enough
// for a local broker round-trip.
// in: ctx, cmd (CorrelationData is filled in). out: raw data from response, error.
func (c *Client) sendDynsec(ctx context.Context, cmd dynsecCommand) (json.RawMessage, error) {
	if c.c == nil || !c.c.IsConnected() {
		return nil, errors.New("mqtt client not connected")
	}
	cmd.CorrelationData = fmt.Sprintf("thesada-app-%d", dynsecSeq.Add(1))
	if err := c.dynsecResponses(); err != nil {
		return nil, fmt.Errorf("register dynsec tap: %w", err)
	}
	// Buffered by one: the dispatcher never blocks, a second reply is dropped.
	ch := make(chan dynsecResponseItem, 1)
	c.dynsecWaiters.Store(cmd.CorrelationData, ch)
	defer c.dynsecWaiters.Delete(cmd.CorrelationData)

	payload, err := json.Marshal(dynsecEnvelope{Commands: []dynsecCommand{cmd}})
	if err != nil {
		return nil, fmt.Errorf("marshal dynsec cmd: %w", err)
	}
	if err := c.PublishRaw(dynsecCommandTopic, payload, 0, false); err != nil {
		return nil, fmt.Errorf("publish dynsec cmd: %w", err)
	}

	select {
	case r := <-ch:
		if r.Error != "" {
			return nil, fmt.Errorf("dynsec %s: %s", cmd.Command, r.Error)
		}
		return r.Data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// dynsecResponses registers the one response tap on first use. It lives as
// long as the client. in: none. out: the registration error, every time.
func (c *Client) dynsecResponses() error {
	c.dynsecOnce.Do(func() {
		_, c.dynsecTapErr = c.RegisterTap(dynsecResponseTopic, c.dispatchDynsec)
	})
	return c.dynsecTapErr
}

// dispatchDynsec parses one response frame and hands each item to its waiter.
// json.RawMessage copies, so Data does not alias the paho payload.
// in: tap sink arguments. out: none.
func (c *Client) dispatchDynsec(_ string, p []byte, _ bool, _ byte) {
	var env dynsecResponseEnvelope
	if err := json.Unmarshal(p, &env); err != nil {
		slog.Debug("mqtt.dynsec.response_unparsed", "bytes", len(p), "err", err)
		return
	}
	for _, r := range env.Responses {
		v, ok := c.dynsecWaiters.Load(r.CorrelationData)
		if !ok {
			continue
		}
		select {
		case v.(chan dynsecResponseItem) <- r:
		default:
		}
	}
}

// IsDynsecAlreadyExists reports whether err is a dynsec "already exists"
// style error. Used by callers that want idempotent create semantics
// (retrying a pair operation after partial failure must not trip on
// the already-present role / client).
// in: err. out: true if "already exists" shaped.
func IsDynsecAlreadyExists(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "already exists") || strings.Contains(s, "already has")
}

// CreateDynsecRole creates a role with the given ACLs. Idempotent from the
// caller's perspective: an "already exists" error is surfaced but callers
// typically use IsDynsecAlreadyExists to swallow it.
// in: ctx, role name, ACL list. out: error.
func (c *Client) CreateDynsecRole(ctx context.Context, name string, acls []DynsecACL) error {
	_, err := c.sendDynsec(ctx, dynsecCommand{
		Command:  "createRole",
		Rolename: name,
		ACLs:     acls,
	})
	return err
}

// SetDynsecRoleACLs replaces an existing role's ACL list (modifyRole with
// acls replaces, not merges; checked against mosquitto 2.1.2).
// in: ctx, role name, full ACL list (must be non-empty). out: error.
func (c *Client) SetDynsecRoleACLs(ctx context.Context, name string, acls []DynsecACL) error {
	_, err := c.sendDynsec(ctx, dynsecCommand{
		Command:  "modifyRole",
		Rolename: name,
		ACLs:     acls,
	})
	return err
}

// DeleteDynsecRole removes a role. Safe to call on a role that does not
// exist - caller should inspect the returned error via
// IsDynsecAlreadyExists-style matching if needed.
// in: ctx, role name. out: error.
func (c *Client) DeleteDynsecRole(ctx context.Context, name string) error {
	_, err := c.sendDynsec(ctx, dynsecCommand{
		Command:  "deleteRole",
		Rolename: name,
	})
	return err
}

// CreateDynsecClient creates a client with the given roles. Password may
// be empty for cert-auth clients on the mTLS listener - use_identity_as_username
// maps the TLS CN to the username, and the dynsec plugin authorizes based
// on the client's attached roles.
// in: ctx, username, password (empty for cert-only), role names. out: error.
func (c *Client) CreateDynsecClient(ctx context.Context, username, password string, roles []string) error {
	rs := make([]DynsecRole, 0, len(roles))
	for _, r := range roles {
		rs = append(rs, DynsecRole{Rolename: r})
	}
	_, err := c.sendDynsec(ctx, dynsecCommand{
		Command:  "createClient",
		Username: username,
		Password: password,
		Roles:    rs,
	})
	return err
}

// IsDynsecNotFound reports whether err means the client or role is already
// gone. A second delete of a removed client is success, not a live ACL.
// in: err. out: true when the broker says it is not found.
func IsDynsecNotFound(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "not found")
}

// dynsecTeardownAttempts is how many times a delete is tried before the
// caller treats the ACL as still live. The gap between tries is short so a
// blip recovers inside the caller's timeout.
const dynsecTeardownAttempts = 3

// RetryDynsecDelete runs op until it succeeds, the broker says the object is
// gone, or the attempts run out. in: ctx, op. out: nil when the object is
// gone, otherwise the last error.
func RetryDynsecDelete(ctx context.Context, op func(context.Context) error) error {
	var err error
	for attempt := 0; attempt < dynsecTeardownAttempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err = op(ctx)
		if err == nil || IsDynsecNotFound(err) {
			return nil
		}
		if attempt+1 == dynsecTeardownAttempts {
			break
		}
		wait := time.Duration(attempt+1) * 200 * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return err
}

// DeleteDynsecClient removes a client. Any active sessions for that
// username are disconnected by the broker on the next auth check.
// in: ctx, username. out: error.
func (c *Client) DeleteDynsecClient(ctx context.Context, username string) error {
	_, err := c.sendDynsec(ctx, dynsecCommand{
		Command:  "deleteClient",
		Username: username,
	})
	return err
}

// dynsecClientInfo is the subset of a getClient response this code needs.
// The broker returns more fields; ignoring them keeps this tolerant to
// mosquitto adding to the payload.
type dynsecClientInfo struct {
	Client struct {
		Username string `json:"username"`
		Disabled bool   `json:"disabled"`
	} `json:"client"`
}

// DynsecClientEnabled reports whether a dynsec client can currently connect.
// A disabled client stays listed by listClients and keeps its password, so
// presence is not evidence it works - only the disabled flag is.
// in: ctx, username. out: enabled, error.
func (c *Client) DynsecClientEnabled(ctx context.Context, username string) (bool, error) {
	data, err := c.sendDynsec(ctx, dynsecCommand{Command: "getClient", Username: username})
	if err != nil {
		return false, err
	}
	var info dynsecClientInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return false, fmt.Errorf("parse getClient response: %w", err)
	}
	return !info.Client.Disabled, nil
}

// RecoveryPathUsable decides whether the hands-off recovery sequence may run.
// It depends entirely on the shared fallback credential being connectable, so
// an error is treated exactly like "disabled": running the sequence blind
// wipes a device's cert and leaves it with no way back onto the broker.
// in: enabled flag and error from DynsecClientEnabled. out: safe to proceed.
func RecoveryPathUsable(enabled bool, err error) bool {
	return err == nil && enabled
}
