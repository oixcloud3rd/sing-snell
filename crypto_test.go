package snell

import (
	"encoding/hex"
	"testing"
)

func TestIdentityHeaderFromPSK(t *testing.T) {
	t.Parallel()

	expected, err := hex.DecodeString("af1349b9f5f9a1a6a0404dea36dcc949")
	if err != nil {
		t.Fatal(err)
	}
	header := IdentityHeaderFromPSK(nil)
	if len(header) != IdentityHeaderLength {
		t.Fatalf("unexpected identity header length: %d", len(header))
	}
	if string(header) != string(expected) {
		t.Fatalf("unexpected identity header: %x", header)
	}
}
