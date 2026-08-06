package snell

import (
	"crypto/tls"
	"net"
)

type KeyingMaterialExporter interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

type tlsConnectionStateProvider interface {
	ConnectionState() tls.ConnectionState
}

func ExportIdentityKeyingMaterial(conn net.Conn) ([]byte, error) {
	if exporter, loaded := conn.(KeyingMaterialExporter); loaded {
		return exporter.ExportKeyingMaterial(IdentityExporterLabel, []byte{}, IdentityExporterLength)
	}
	if stateProvider, loaded := conn.(tlsConnectionStateProvider); loaded {
		state := stateProvider.ConnectionState()
		return state.ExportKeyingMaterial(IdentityExporterLabel, []byte{}, IdentityExporterLength)
	}
	return nil, ErrIdentityExporter
}
