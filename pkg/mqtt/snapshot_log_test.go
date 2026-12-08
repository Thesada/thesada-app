package mqtt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"thesada.app/app/pkg/service"
)

// Content that fails validation is logged by size and sha only, so a secret in
// the rejected bytes never reaches the log.
func TestDriftPull_RejectedContentLogsSizeAndShaOnly(t *testing.T) {
	const prefix = "thesada/t/d"
	const content = "Error: token=s3cr3t-value"
	c := &Client{cliTimeout: time.Second,
		services: &service.Services{DeviceFiles: &service.DeviceFilesService{}}}
	c.c = &answerBroker{answer: func(_ string, p []byte) {
		var env cliEnvelope
		if err := json.Unmarshal(p, &env); err != nil {
			t.Errorf("fs.cat envelope %q: %v", p, err)
			return
		}
		offset, done, data := 0, true, content
		reply, _ := json.Marshal(CLIResponse{Cmd: "fs.cat", ReqID: env.ReqID, OK: true,
			Offset: &offset, Done: &done, Data: &data})
		c.fanoutTaps(CLIResponseTopic(prefix), reply, false, 0)
	}}

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	c.pullAndSnapshot("t", uuid.New(), prefix, "/scripts/main.lua", "drift", "")

	logged := buf.String()
	if !strings.Contains(logged, "failed validation") {
		t.Fatalf("no validation log line, got %q", logged)
	}
	if strings.Contains(logged, "s3cr3t") || strings.Contains(logged, "token=") {
		t.Errorf("rejected bytes reached the log: %q", logged)
	}
	sum := sha256.Sum256([]byte(content))
	if !strings.Contains(logged, "sha256="+hex.EncodeToString(sum[:])) || !strings.Contains(logged, "bytes=25") {
		t.Errorf("log = %q, want bytes=25 and the content sha256", logged)
	}
}
