package mqtt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/google/uuid"
)

// CLIResponse is the parsed JSON response from a device CLI command.
type CLIResponse struct {
	Cmd    string   `json:"cmd"`
	ReqID  string   `json:"req_id,omitempty"`
	OK     bool     `json:"ok"`
	Output []string `json:"output,omitempty"`
	// Pagination fields (firmware v1.4.6+). A command whose output
	// overflows the device publish buffer is split across multiple
	// cli_response messages, each with a 0-indexed Page and a More flag;
	// the final page carries More=false. Pre-1.4.6 firmware omits both
	// and the single message is the whole response. CLIRequest /
	// CLIRequestRaw accumulate pages transparently, so a CLIResponse
	// they return always has Page/More nil and Output holding the
	// concatenated result.
	Page *int  `json:"page,omitempty"`
	More *bool `json:"more,omitempty"`
	// Chunked fs.cat fields (present when offset/length requested)
	Total  *int    `json:"total,omitempty"`
	Offset *int    `json:"offset,omitempty"`
	Length *int    `json:"length,omitempty"`
	Done   *bool   `json:"done,omitempty"`
	Data   *string `json:"data,omitempty"`
	// Correlated is set by CLIRequest when every page echoed this request's req_id.
	Correlated bool `json:"-"`
}

// ErrUncorrelated is a reply that did not echo the request's req_id. A stored fact needs the echo.
var ErrUncorrelated = errors.New("device reply did not echo the request id")

// awaitPagedCLIResponse reads cli_response payloads off ch and assembles a
// complete CLIResponse. Firmware v1.4.6+ paginates oversized output across
// multiple messages (0-indexed Page, More flag; the final page carries
// More=false). This concatenates each page's Output in Page order and
// returns once the final page and every lower-indexed page have arrived.
// Single-page responses and pre-1.4.6 firmware (no Page/More) return on
// the first message. Pages may arrive out of order - the assembly is
// keyed by Page index, not arrival order. The returned CLIResponse has
// Page/More cleared.
// in: ctx, ch (raw cli_response payload bytes). out: assembled *CLIResponse, error.
func awaitPagedCLIResponse(ctx context.Context, ch <-chan []byte) (*CLIResponse, error) {
	pages := make(map[int][]string)
	var (
		final     CLIResponse
		haveFinal bool
		ids       = make(map[string]bool)
	)
	for {
		select {
		case raw := <-ch:
			var resp CLIResponse
			if err := json.Unmarshal(raw, &resp); err != nil {
				return nil, fmt.Errorf("parse response: %w", err)
			}
			page := 0
			if resp.Page != nil {
				page = *resp.Page
			}
			pages[page] = resp.Output
			ids[resp.ReqID] = true
			// More absent or false marks the last page. Older firmware
			// omits More entirely, so its single message is the final
			// (and only) page.
			if resp.More == nil || !*resp.More {
				final = resp
				haveFinal = true
			}
			if !haveFinal {
				continue
			}
			finalIdx := 0
			if final.Page != nil {
				finalIdx = *final.Page
			}
			combined := make([]string, 0)
			complete := true
			for i := 0; i <= finalIdx; i++ {
				pg, ok := pages[i]
				if !ok {
					complete = false
					break
				}
				combined = append(combined, pg...)
			}
			if !complete {
				continue
			}
			final.Output = combined
			final.Page = nil
			final.More = nil
			// Pages under different ids are not one echoed reply.
			if len(ids) > 1 {
				final.ReqID = ""
			}
			return &final, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// cliEnvelope wraps a CLI command payload so the firmware (v1.4.5+, the
// supported floor service.MinFirmwareVersion) can echo req_id back on
// cli_response for correlation. The firmware unwraps `args` and runs the
// command with that as the raw payload (binary protocols see the same path\n
// content / type\nPEM bytes inside the args string). Firmware below the
// floor runs the envelope JSON as a literal arg, so cert.set and secret.set
// through CLIRequestFields work only from 1.4.5 on.
type cliEnvelope struct {
	ReqID string `json:"req_id"`
	Args  string `json:"args"`
}

// cliInputBuffer is the device's command input buffer (buffer_in) in bytes.
const cliInputBuffer = 4096

// cliEnvelopeFits reports whether payload still fits the device buffer once
// enveloped: JSON escaping grows every newline and quote of a PEM.
// in: payload. out: true when the envelope is at most cliInputBuffer bytes.
func cliEnvelopeFits(payload string) bool {
	env, err := json.Marshal(cliEnvelope{ReqID: "00000000-0000-0000-0000-000000000000", Args: payload})
	return err == nil && len(env) <= cliInputBuffer
}

// cliLock is a per-device mutex whose wait can end with the caller's deadline.
type cliLock struct{ ch chan struct{} }

// Lock waits for the lock without a deadline.
func (l *cliLock) Lock() { l.ch <- struct{}{} }

// Unlock releases the lock.
func (l *cliLock) Unlock() { <-l.ch }

// lockCtx waits for the lock until ctx ends. in: ctx. out: ctx.Err() when it
// ended first, nil with the lock held.
func (l *cliLock) lockCtx(ctx context.Context) error {
	select {
	case l.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// cliLockFor returns a lock unique to the given device. Lazily initialised
// so the map never grows beyond devices that actually receive CLI traffic.
// Held for the duration of one CLIRequest.
// in: topic prefix. out: lock pointer (never nil).
func (c *Client) cliLockFor(topicPrefix string) *cliLock {
	c.cliMu.Lock()
	defer c.cliMu.Unlock()
	if c.cliLocks == nil {
		c.cliLocks = make(map[string]*cliLock)
	}
	m, ok := c.cliLocks[topicPrefix]
	if !ok {
		m = &cliLock{ch: make(chan struct{}, 1)}
		c.cliLocks[topicPrefix] = m
	}
	return m
}

// cliMatchesRequest reports whether a response payload answers this request.
// Correlates on req_id when the firmware echoed one, else on the command name.
// in: payload, reqID ("" when unenveloped), command. out: true when ours.
func cliMatchesRequest(payload []byte, reqID, command string) bool {
	var probe struct {
		ReqID string `json:"req_id"`
		Cmd   string `json:"cmd"`
	}
	// An unparseable frame is left for the caller to reject on its own terms.
	if err := json.Unmarshal(payload, &probe); err != nil {
		return true
	}
	if probe.ReqID != "" && reqID != "" {
		return probe.ReqID == reqID
	}
	// Pre-req_id firmware, and the raw path, have only the command name: a
	// binary handler reads the payload as bytes and never parses an envelope,
	// so there is no id to echo. Without this a late reply to the PREVIOUS
	// command is consumed as this one's - a device error read as success.
	return probe.Cmd == "" || probe.Cmd == command
}

// tapCLIResponses feeds payloads from the CLI response topic to fn.
// in: topicPrefix, fn (called per payload). out: cancel func, error.
func (c *Client) tapCLIResponses(topicPrefix string, fn func([]byte)) (func(), error) {
	// A retained reply predates this subscription; never this request's answer.
	handler := func(_ string, p []byte, retained bool, _ byte) {
		if retained {
			return
		}
		fn(p)
	}
	return c.RegisterTap(CLIResponseTopic(topicPrefix), handler)
}

// CLIRequest sends a CLI command to a device via MQTT and waits for the
// response. topicPrefix is the device's full MQTT prefix (e.g.
// "thesada/acme/owb"). command is the CLI command name (e.g.
// "fs.cat", "config.dump"). payload is the command argument (empty string
// for no-arg commands). Context controls the timeout.
//
// Per-device serialization: holds cliLockFor(topicPrefix) for the duration
// of the call so two concurrent CLIRequests against the same device do not
// race on the shared cli_response topic. req_id correlation (firmware
// v1.4.5+) filters out late or retained-replay responses with a different
// id so the second call cannot accidentally consume the first call's
// late reply. Older firmware that ignores req_id is matched on cmd only,
// so a late reply to an earlier same-command request can still be taken.
// in: ctx, topicPrefix, command, payload. out: *CLIResponse, error.
func (c *Client) CLIRequest(ctx context.Context, topicPrefix, command, payload string) (*CLIResponse, error) {
	if c.c == nil || !c.c.IsConnected() {
		return nil, errors.New("mqtt client not connected")
	}

	lock := c.cliLockFor(topicPrefix)
	if err := lock.lockCtx(ctx); err != nil {
		return nil, err
	}
	defer lock.Unlock()
	// A deadline spent waiting for the lock must not still send the command.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	reqID := uuid.NewString()
	env, err := json.Marshal(cliEnvelope{ReqID: reqID, Args: payload})
	if err != nil {
		return nil, fmt.Errorf("marshal envelope: %w", err)
	}

	// Buffered well past any realistic page count so the non-blocking
	// tap send below never drops an intermediate page of a paginated
	// response (firmware v1.4.6+).
	ch := make(chan []byte, 64)
	cancel, err := c.tapCLIResponses(topicPrefix, func(p []byte) {
		if !cliMatchesRequest(p, reqID, command) {
			return
		}
		select {
		case ch <- append([]byte(nil), p...):
		default:
		}
	})
	if err != nil {
		return nil, fmt.Errorf("register tap: %w", err)
	}
	defer cancel()

	cmdTopic := CLICommandTopic(topicPrefix, command)
	// A stalled publish may still reach the device, so keep listening: the
	// reply, or ctx's deadline, settles it instead of a definite failure.
	if err := c.PublishRaw(cmdTopic, env, 0, false); err != nil && !errors.Is(err, ErrPublishTimeout) {
		return nil, fmt.Errorf("publish: %w", err)
	}

	resp, err := awaitPagedCLIResponse(ctx, ch)
	if resp != nil {
		resp.Correlated = resp.ReqID == reqID
	}
	return resp, err
}

// CLIRequestStateful is CLIRequest for a reply that feeds a stored fact. A reply without
// the echoed req_id comes back with ErrUncorrelated, for display only. out: response, error.
func (c *Client) CLIRequestStateful(ctx context.Context, topicPrefix, command, payload string) (*CLIResponse, error) {
	resp, err := c.CLIRequest(ctx, topicPrefix, command, payload)
	if err == nil && !resp.Correlated {
		return resp, ErrUncorrelated
	}
	return resp, err
}

// CLIRequestFieldsStateful is CLIRequestFields under the CLIRequestStateful rule. A payload
// that cannot go in the envelope is never sent, as its reply could not correlate.
func (c *Client) CLIRequestFieldsStateful(ctx context.Context, topicPrefix, command string, payload []byte) (*CLIResponse, error) {
	if !utf8.Valid(payload) || bytes.IndexByte(payload, 0) >= 0 || !cliEnvelopeFits(string(payload)) {
		return nil, ErrUncorrelated
	}
	return c.CLIRequestStateful(ctx, topicPrefix, command, string(payload))
}

// CLIRequestFields sends a "<key>\n<value>" payload (cert.set, secret.set)
// inside the req_id envelope, so the reply correlates on req_id. Firmware
// unwraps args before its binary handlers. Bytes JSON cannot carry exactly
// (invalid UTF-8, NUL), and a payload whose envelope would pass the device
// input buffer, fall back to CLIRequestRaw.
// in: ctx, topicPrefix, command, payload. out: *CLIResponse, error.
func (c *Client) CLIRequestFields(ctx context.Context, topicPrefix, command string, payload []byte) (*CLIResponse, error) {
	if utf8.Valid(payload) && bytes.IndexByte(payload, 0) < 0 && cliEnvelopeFits(string(payload)) {
		return c.CLIRequest(ctx, topicPrefix, command, string(payload))
	}
	return c.CLIRequestRaw(ctx, topicPrefix, command, payload)
}

// CLISend publishes a CLI command without waiting for its reply, for a command
// whose reply may never come (restart, cert.clear). It holds the per-device lock
// for the publish and sends the req_id envelope, so its reply carries its own
// req_id and no concurrent same-command request takes it. A deadline spent in
// the lock queue sends nothing. A publish timeout is ErrPublishTimeout.
// in: ctx, topicPrefix, command, payload. out: error.
func (c *Client) CLISend(ctx context.Context, topicPrefix, command, payload string) error {
	if c.c == nil || !c.c.IsConnected() {
		return errors.New("mqtt client not connected")
	}
	lock := c.cliLockFor(topicPrefix)
	if err := lock.lockCtx(ctx); err != nil {
		return err
	}
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	env, err := json.Marshal(cliEnvelope{ReqID: uuid.NewString(), Args: payload})
	if err != nil {
		return fmt.Errorf("marshal envelope: %w", err)
	}
	return c.PublishRaw(CLICommandTopic(topicPrefix, command), env, 0, false)
}

// CLISendFor sends with CLISend when enveloped, else with CLISendRaw. Callers
// pass service.FirmwareMeetsFloor for the device, so firmware below the floor
// gets the raw payload it reads. in: ctx, enveloped, topicPrefix, command, payload. out: error.
func (c *Client) CLISendFor(ctx context.Context, enveloped bool, topicPrefix, command, payload string) error {
	if enveloped {
		return c.CLISend(ctx, topicPrefix, command, payload)
	}
	return c.CLISendRaw(ctx, topicPrefix, command, payload)
}

// CLISendRaw is CLISend without the req_id envelope, for firmware below
// service.MinFirmwareVersion, which runs an envelope as a literal argument.
// An empty payload goes out as "{}". Same lock and deadline rules as CLISend.
// in: ctx, topicPrefix, command, payload. out: error.
func (c *Client) CLISendRaw(ctx context.Context, topicPrefix, command, payload string) error {
	if c.c == nil || !c.c.IsConnected() {
		return errors.New("mqtt client not connected")
	}
	lock := c.cliLockFor(topicPrefix)
	if err := lock.lockCtx(ctx); err != nil {
		return err
	}
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if payload == "" {
		payload = "{}"
	}
	return c.PublishRaw(CLICommandTopic(topicPrefix, command), []byte(payload), 0, false)
}

// CLIRequestRaw sends a CLI command with a raw byte payload, used for the
// fs.write and fs.append chunks. Firmware would unwrap an envelope here too,
// but JSON escaping grows a 3900-byte chunk past the device input buffer and
// a chunk cut inside a UTF-8 rune would be rewritten, so chunks stay raw and
// correlate on the command name. The per-device mutex still serializes.
func (c *Client) CLIRequestRaw(ctx context.Context, topicPrefix, command string, rawPayload []byte) (*CLIResponse, error) {
	if c.c == nil || !c.c.IsConnected() {
		return nil, errors.New("mqtt client not connected")
	}

	lock := c.cliLockFor(topicPrefix)
	if err := lock.lockCtx(ctx); err != nil {
		return nil, err
	}
	defer lock.Unlock()
	// A deadline spent waiting for the lock must not still send the command.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Buffered well past any realistic page count so the non-blocking
	// tap send below never drops an intermediate page of a paginated
	// response (firmware v1.4.6+).
	ch := make(chan []byte, 64)
	cancel, err := c.tapCLIResponses(topicPrefix, func(p []byte) {
		// No envelope on this path, so no req_id to correlate on.
		if !cliMatchesRequest(p, "", command) {
			return
		}
		select {
		case ch <- append([]byte(nil), p...):
		default:
		}
	})
	if err != nil {
		return nil, fmt.Errorf("register tap: %w", err)
	}
	defer cancel()

	cmdTopic := CLICommandTopic(topicPrefix, command)
	pubPayload := rawPayload
	// SIM7080G modem-native MQTT silently drops +SMSUB: URCs for empty-
	// payload publishes (verified 2026-05-08 against LilyGO vendor reference
	// firmware on the same broker / SIM / cellular session). Substitute "{}"
	// so the URC always fires; firmware binary handlers treat an empty
	// payload the same as missing args.
	if len(pubPayload) == 0 {
		pubPayload = []byte("{}")
	}
	if err := c.PublishRaw(cmdTopic, pubPayload, 0, false); err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}

	return awaitPagedCLIResponse(ctx, ch)
}
