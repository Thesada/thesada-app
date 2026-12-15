//go:build integration

// CLISend publishes without waiting, under the per-device lock and with a
// req_id, so its late reply is not taken by the next same-command request.
//
//	go test -tags integration -run TestCLISend ./pkg/mqtt/...
package mqtt

import (
	"context"
	"errors"
	"testing"
	"time"

	paho "github.com/eclipse/paho.mqtt.golang"

	"thesada.app/app/pkg/mqtt/mqtttest"
	"thesada.app/app/pkg/service/servicetest"
)

func TestCLISend_LateReplyNotTakenBySameCommandRequest(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	broker := mqtttest.StartMosquitto(t)
	c := startBrokerClient(t, env, broker)

	const tenant = "clisend1"
	env.SeedTenant(t, tenant)
	if err := env.Services.Tenants.Refresh(); err != nil {
		t.Fatalf("refresh tenant slugs: %v", err)
	}
	prefix := "thesada/" + tenant + "/dev1"
	fd := mqtttest.NewFakeDevice(t, broker, prefix)
	// The sent command answers after the request has registered its tap.
	fd.Handle("ota.check", func(args string, raw []byte) []mqtttest.Response {
		if args == "--force" || string(raw) == "--force" {
			time.Sleep(300 * time.Millisecond)
			return mqtttest.OK("reply to the send")
		}
		time.Sleep(time.Second)
		return mqtttest.OK("reply to the request")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.CLISend(ctx, prefix, "ota.check", "--force"); err != nil {
		t.Fatalf("CLISend: %v", err)
	}
	resp, err := c.CLIRequest(ctx, prefix, "ota.check", "")
	if err != nil {
		t.Fatalf("CLIRequest: %v", err)
	}
	if len(resp.Output) != 1 || resp.Output[0] != "reply to the request" {
		t.Fatalf("request took %v, want its own reply", resp.Output)
	}
}

func TestCLISend_DeadlineSpentInLockQueueSendsNothing(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	broker := mqtttest.StartMosquitto(t)
	c := startBrokerClient(t, env, broker)

	const tenant = "clisend2"
	env.SeedTenant(t, tenant)
	if err := env.Services.Tenants.Refresh(); err != nil {
		t.Fatalf("refresh tenant slugs: %v", err)
	}
	prefix := "thesada/" + tenant + "/dev1"
	fd := mqtttest.NewFakeDevice(t, broker, prefix)
	fd.Handle("restart", func(string, []byte) []mqtttest.Response { return mqtttest.OK("restarting") })

	lock := c.cliLockFor(prefix)
	lock.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- c.CLISend(ctx, prefix, "restart", "") }()
	time.Sleep(300 * time.Millisecond)
	lock.Unlock()
	err := <-done
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the deadline", err)
	}
	time.Sleep(time.Second)
	if n := fd.Calls("restart"); n != 0 {
		t.Fatalf("restart reached the device %d time(s) after its deadline", n)
	}

	// Control: with the lock free the same send reaches the device.
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.CLISend(ctx, prefix, "restart", ""); err != nil {
		t.Fatalf("control CLISend: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for fd.Calls("restart") == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := fd.Calls("restart"); n != 1 {
		t.Fatalf("control: restart calls = %d, want 1", n)
	}
}

func TestCLISendRaw_SendsPayloadUnwrapped(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	broker := mqtttest.StartMosquitto(t)
	c := startBrokerClient(t, env, broker)

	const tenant = "clisend3"
	env.SeedTenant(t, tenant)
	if err := env.Services.Tenants.Refresh(); err != nil {
		t.Fatalf("refresh tenant slugs: %v", err)
	}
	prefix := "thesada/" + tenant + "/dev1"
	// A plain subscriber sees the wire bytes: the fake device would unwrap an envelope.
	got := make(chan string, 2)
	sniff := paho.NewClient(paho.NewClientOptions().AddBroker(broker).SetClientID("clisend3-sniff"))
	if tok := sniff.Connect(); tok.Wait() && tok.Error() != nil {
		t.Fatalf("sniffer connect: %v", tok.Error())
	}
	defer sniff.Disconnect(100)
	for _, cmd := range []string{"config.set", "restart"} {
		if tok := sniff.Subscribe(CLICommandTopic(prefix, cmd), 0, func(_ paho.Client, m paho.Message) {
			got <- string(m.Payload())
		}); tok.Wait() && tok.Error() != nil {
			t.Fatalf("subscribe %s: %v", cmd, tok.Error())
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tc := range []struct{ cmd, payload, want string }{
		{"config.set", "mqtt.port 1883", "mqtt.port 1883"},
		{"restart", "", "{}"},
	} {
		if err := c.CLISendRaw(ctx, prefix, tc.cmd, tc.payload); err != nil {
			t.Fatalf("CLISendRaw %s: %v", tc.cmd, err)
		}
		select {
		case raw := <-got:
			if raw != tc.want {
				t.Fatalf("%s payload = %q, want %q", tc.cmd, raw, tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s never reached the broker", tc.cmd)
		}
	}
}
