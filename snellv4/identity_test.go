package snellv4

import (
	"bytes"
	"encoding/binary"
	"testing"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common/buf"
)

func TestClientIdentity(t *testing.T) {
	t.Parallel()

	psk := []byte("identity-test-psk")
	client, err := NewClient(ClientOptions{PSK: psk, Identity: snell.IdentityV1})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(client.identity, snell.IdentityHeaderFromPSK(psk)) {
		t.Fatalf("unexpected client identity: %x", client.identity)
	}
}

func TestIdentitySliceRecordPrefix(t *testing.T) {
	t.Parallel()

	testIdentityRecordPrefix(t, false)
}

func TestIdentityBufferRecordPrefix(t *testing.T) {
	t.Parallel()

	testIdentityRecordPrefix(t, true)
}

func TestIdentityOnlyOnFirstRecord(t *testing.T) {
	t.Parallel()

	psk := []byte("identity-test-psk")
	w := &writer{psk: psk, identity: snell.IdentityHeaderFromPSK(psk)}
	payload := []byte("hello")
	first, err := w.makeSliceRecordLocked(payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	second, err := w.makeSliceRecordLocked(payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Release()
	if extra := first.Len() - second.Len(); extra != snell.SaltLen+len(identityV1WireMagic)+snell.IdentityHeaderLength {
		t.Fatalf("unexpected first-record prefix length: %d", extra)
	}
}

func testIdentityRecordPrefix(t *testing.T, bufferPath bool) {
	t.Helper()
	psk := []byte("identity-test-psk")
	identity := snell.IdentityHeaderFromPSK(psk)
	w := &writer{psk: psk, identity: identity}
	payload := []byte("hello")

	var record *buf.Buffer
	var err error
	if bufferPath {
		frontHeadroom := snell.SaltLen + identityWireHeaderLen(identity, nil) + snell.HeaderCipherLen
		buffer := buf.NewSize(frontHeadroom + len(payload) + snell.AEADTagLen)
		buffer.Resize(frontHeadroom, 0)
		_, err = buffer.Write(payload)
		if err == nil {
			record, err = w.makeBufferRecordLocked(buffer, 0)
		}
	} else {
		record, err = w.makeSliceRecordLocked(payload, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer record.Release()

	wire := record.Bytes()
	magicStart := snell.SaltLen
	identityStart := magicStart + len(identityV1WireMagic)
	headerStart := identityStart + snell.IdentityHeaderLength
	if got := string(wire[magicStart:identityStart]); got != identityV1WireMagic {
		t.Fatalf("unexpected identity magic: %q", got)
	}
	if got := wire[identityStart:headerStart]; !bytes.Equal(got, identity) {
		t.Fatalf("unexpected identity: %x", got)
	}

	aead, err := snell.NewAEAD(snell.DeriveKey(psk, wire[:snell.SaltLen]))
	if err != nil {
		t.Fatal(err)
	}
	header, err := aead.Open(nil, make([]byte, snell.NonceLen), wire[headerStart:headerStart+snell.HeaderCipherLen], nil)
	if err != nil {
		t.Fatal(err)
	}
	if header[0] != snell.HeaderVersion || binary.BigEndian.Uint16(header[5:7]) != uint16(len(payload)) {
		t.Fatalf("unexpected record header: %x", header)
	}
}
