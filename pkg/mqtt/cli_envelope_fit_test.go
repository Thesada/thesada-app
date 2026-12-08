package mqtt

import (
	"strings"
	"testing"
)

// A PEM that fits the device buffer raw can pass it once JSON escapes its
// newlines, so CLIRequestFields sends that one raw.
func TestCLIEnvelopeFits(t *testing.T) {
	line := strings.Repeat("A", 64) + "\n"
	small := "cert\n" + strings.Repeat(line, 40)
	if !cliEnvelopeFits(small) {
		t.Fatalf("a %d-byte PEM must fit the envelope", len(small))
	}
	big := "cert\n" + strings.Repeat(line, 62)
	if len(big) > cliInputBuffer {
		t.Fatalf("test PEM is %d bytes, it must fit the buffer raw", len(big))
	}
	if cliEnvelopeFits(big) {
		t.Fatalf("a %d-byte PEM grows past %d bytes once escaped and must not go enveloped", len(big), cliInputBuffer)
	}
}
