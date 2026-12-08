package mqtt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsDynsecAlreadyExists(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"already exists", errors.New("role already exists"), true},
		{"already has", errors.New("client already has this role"), true},
		{"unrelated", errors.New("connection refused"), false},
		{"wrapped", fmt.Errorf("create role: %w", errors.New("already exists")), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDynsecAlreadyExists(tt.err); got != tt.want {
				t.Errorf("IsDynsecAlreadyExists() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsDynsecNotFound(t *testing.T) {
	if IsDynsecNotFound(nil) {
		t.Fatal("nil is not a missing object")
	}
	if !IsDynsecNotFound(errors.New("Client not found")) {
		t.Fatal("missing client must count as gone")
	}
	if IsDynsecNotFound(errors.New("connection refused")) {
		t.Fatal("a transport error is not gone")
	}
}

func TestRetryDynsecDelete(t *testing.T) {
	ctx := context.Background()
	var calls int
	err := RetryDynsecDelete(ctx, func(context.Context) error {
		calls++
		if calls < 3 {
			return errors.New("timeout")
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("retry = %v after %d calls, want nil after 3", err, calls)
	}

	calls = 0
	err = RetryDynsecDelete(ctx, func(context.Context) error {
		calls++
		return errors.New("Client not found")
	})
	if err != nil || calls != 1 {
		t.Fatalf("not found = %v after %d calls, want nil after 1", err, calls)
	}

	calls = 0
	err = RetryDynsecDelete(ctx, func(context.Context) error {
		calls++
		return errors.New("connection refused")
	})
	if err == nil || calls != 3 {
		t.Fatalf("exhausted = %v after %d calls, want error after 3", err, calls)
	}
}

// Replies to other callers' commands share the response topic. They must not
// fill the waiter's buffer and push its own reply out.
func TestSendDynsec_ForeignRepliesDoNotCrowdOutOurs(t *testing.T) {
	c := &Client{}
	c.c = &answerBroker{answer: func(_ string, p []byte) {
		var env dynsecEnvelope
		if err := json.Unmarshal(p, &env); err != nil || len(env.Commands) != 1 {
			t.Errorf("command envelope %q: %v", p, err)
			return
		}
		for _, id := range []string{"other-1", "other-2", env.Commands[0].CorrelationData} {
			resp := fmt.Sprintf(`{"responses":[{"command":"createRole","correlationData":%q}]}`, id)
			c.fanoutTaps(dynsecResponseTopic, []byte(resp), false, 0)
		}
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.CreateDynsecRole(ctx, "role", nil); err != nil {
		t.Fatalf("our reply arrived after two foreign ones, got %v", err)
	}
}

// Concurrent dynsec calls share one response tap: each frame is parsed once
// and handed to its waiter by correlation id.
func TestSendDynsec_ConcurrentCallsShareOneTap(t *testing.T) {
	c := &Client{}
	const n = 3
	var mu sync.Mutex
	var pending []string
	tapsAtAnswer := -1
	c.c = &answerBroker{answer: func(_ string, p []byte) {
		var env dynsecEnvelope
		if err := json.Unmarshal(p, &env); err != nil || len(env.Commands) != 1 {
			t.Errorf("command envelope %q: %v", p, err)
			return
		}
		mu.Lock()
		pending = append(pending, env.Commands[0].CorrelationData)
		ready := len(pending) == n
		ids := append([]string(nil), pending...)
		mu.Unlock()
		if !ready {
			return
		}
		go func() {
			// Every caller has registered by the time its publish ran.
			c.mu.RLock()
			tapsAtAnswer = len(c.taps)
			c.mu.RUnlock()
			for _, id := range ids {
				c.fanoutTaps(dynsecResponseTopic, []byte(fmt.Sprintf(`{"responses":[{"command":"createRole","correlationData":%q}]}`, id)), false, 0)
			}
		}()
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = c.CreateDynsecRole(ctx, fmt.Sprintf("role-%d", i), nil)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if tapsAtAnswer != 1 {
		t.Fatalf("%d taps on the response topic for %d waiting calls, want 1", tapsAtAnswer, n)
	}
}

// A reply that is not JSON is logged at debug, so a broken broker answer is
// not only a silent timeout.
func TestSendDynsec_UnparsedReplyIsLogged(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	c := &Client{}
	c.c = &answerBroker{answer: func(string, []byte) {
		c.fanoutTaps(dynsecResponseTopic, []byte(`{"responses":[`), false, 0)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := c.CreateDynsecRole(ctx, "role", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("broken reply = %v, want the deadline", err)
	}
	if !strings.Contains(logs.String(), "mqtt.dynsec.response_unparsed") {
		t.Fatalf("no debug line for the broken reply: %q", logs.String())
	}
}

// The reply data is a copy, so the client may reuse the payload buffer.
func TestSendDynsec_DataDoesNotAliasThePayload(t *testing.T) {
	c := &Client{}
	var frame []byte
	c.c = &answerBroker{answer: func(_ string, p []byte) {
		var env dynsecEnvelope
		_ = json.Unmarshal(p, &env)
		frame = []byte(fmt.Sprintf(`{"responses":[{"command":"listClients","correlationData":%q,"data":{"k":"original"}}]}`, env.Commands[0].CorrelationData))
		c.fanoutTaps(dynsecResponseTopic, frame, false, 0)
		for i := range frame {
			frame[i] = 'x'
		}
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	data, err := c.sendDynsec(ctx, dynsecCommand{Command: "listClients"})
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"k":"original"}` {
		t.Fatalf("data = %s after the payload buffer was reused", data)
	}
}
