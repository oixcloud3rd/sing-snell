package snellv5

import (
	"bytes"
	"errors"
	"net"
	"testing"

	snell "github.com/sagernet/sing-snell"
)

type identityExporterConn struct {
	net.Conn
	exporter []byte
}

func (c *identityExporterConn) ExportKeyingMaterial(string, []byte, int) ([]byte, error) {
	if len(c.exporter) == 0 {
		return nil, snell.ErrIdentityExporter
	}
	return append([]byte(nil), c.exporter...), nil
}

func TestVerifyIdentity(t *testing.T) {
	psk := []byte("identity-server-test")
	salt := bytes.Repeat([]byte{0x5a}, snell.SaltLen)
	exporter := make([]byte, snell.IdentityExporterLength)
	for index := range exporter {
		exporter[index] = byte(index)
	}
	v2Tag, err := snell.IdentityV2AuthTag(psk, exporter, salt)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		enabled  bool
		header   []byte
		exporter []byte
		wantErr  error
	}{
		{name: "disabled"},
		{name: "v1", enabled: true, header: joinIdentityParts([]byte(snell.IdentityV1Magic), snell.IdentityHeaderFromPSK(psk))},
		{name: "v1 mismatch", enabled: true, header: joinIdentityParts([]byte(snell.IdentityV1Magic), bytes.Repeat([]byte{1}, snell.IdentityHeaderLength)), wantErr: snell.ErrIdentityMismatch},
		{name: "v2", enabled: true, header: joinIdentityParts([]byte(snell.IdentityV2Magic), snell.IdentityV2HeaderFromPSK(psk), v2Tag), exporter: exporter},
		{name: "v2 tag mismatch", enabled: true, header: joinIdentityParts([]byte(snell.IdentityV2Magic), snell.IdentityV2HeaderFromPSK(psk), bytes.Repeat([]byte{1}, snell.IdentityAuthTagLength)), exporter: exporter, wantErr: snell.ErrIdentityMismatch},
		{name: "v2 exporter unavailable", enabled: true, header: joinIdentityParts([]byte(snell.IdentityV2Magic), snell.IdentityV2HeaderFromPSK(psk), v2Tag), wantErr: snell.ErrIdentityExporter},
		{name: "unknown magic", enabled: true, header: joinIdentityParts([]byte("DLSNID03"), bytes.Repeat([]byte{1}, snell.IdentityHeaderLength)), wantErr: snell.ErrIdentityMismatch},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			service := &Service{psk: psk, identity: testCase.enabled}
			serverConn, clientConn := net.Pipe()
			defer serverConn.Close()
			defer clientConn.Close()
			if len(testCase.header) > 0 {
				go func() { _, _ = clientConn.Write(testCase.header) }()
			}
			err := service.verifyIdentity(&identityExporterConn{Conn: serverConn, exporter: testCase.exporter}, salt)
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func joinIdentityParts(parts ...[]byte) []byte {
	var result []byte
	for _, part := range parts {
		result = append(result, part...)
	}
	return result
}
