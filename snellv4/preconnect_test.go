package snellv4

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv5"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type preconnectExporterConn struct {
	net.Conn
	exporter []byte
}

func (c *preconnectExporterConn) ExportKeyingMaterial(string, []byte, int) ([]byte, error) {
	return append([]byte(nil), c.exporter...), nil
}

type preconnectDialer struct {
	service  snell.Service
	exporter []byte
	failAt   int32
	hang     bool
	count    atomic.Int32
}

func (d *preconnectDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	count := d.count.Add(1)
	if d.failAt != 0 && count == d.failAt {
		return nil, errors.New("injected dial failure")
	}
	clientConn, serverConn := net.Pipe()
	clientWrapped := &preconnectExporterConn{Conn: clientConn, exporter: d.exporter}
	serverWrapped := &preconnectExporterConn{Conn: serverConn, exporter: d.exporter}
	if !d.hang {
		go func() {
			_ = d.service.NewConnection(context.Background(), serverWrapped, M.Socksaddr{}, nil)
		}()
	}
	return clientWrapped, nil
}

func (d *preconnectDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

type preconnectHandler struct{}

func (preconnectHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		_, err := conn.Write([]byte("ok"))
		if onClose != nil {
			onClose(err)
		}
	}()
}

func (preconnectHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	err := conn.Close()
	if onClose != nil {
		onClose(err)
	}
}

func TestPreconnectIdentityV2Reuse(t *testing.T) {
	psk := []byte("preconnect-identity-v2")
	exporter := make([]byte, snell.IdentityExporterLength)
	for index := range exporter {
		exporter[index] = byte(index)
	}
	service, err := snellv5.NewService(snellv5.ServiceOptions{PSK: psk, Identity: snell.IdentityV2, Handler: preconnectHandler{}})
	if err != nil {
		t.Fatal(err)
	}
	dialer := &preconnectDialer{service: service, exporter: exporter}
	client, err := NewClient(ClientOptions{PSK: psk, Identity: snell.IdentityV2, Reuse: true, Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err = client.Preconnect(ctx, 2); err != nil {
		t.Fatal(err)
	}
	conn, err := client.DialContext(ctx, M.ParseSocksaddr("example.com:443"))
	if err != nil {
		t.Fatal(err)
	}
	var response [2]byte
	if _, err = io.ReadFull(conn, response[:]); err != nil {
		t.Fatal(err)
	}
	if string(response[:]) != "ok" {
		t.Fatalf("unexpected response: %q", response)
	}
	var eof [1]byte
	if _, err = conn.Read(eof[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected logical EOF, got %v", err)
	}
	_ = conn.Close()
	if count := dialer.count.Load(); count != 2 {
		t.Fatalf("preconnected session was not reused: %d physical connections", count)
	}
}

func TestPreconnectPartialFailureKeepsSuccess(t *testing.T) {
	psk := []byte("preconnect-partial")
	service, err := snellv5.NewService(snellv5.ServiceOptions{PSK: psk, Handler: preconnectHandler{}})
	if err != nil {
		t.Fatal(err)
	}
	dialer := &preconnectDialer{service: service, failAt: 2}
	client, err := NewClient(ClientOptions{PSK: psk, Reuse: true, Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.Preconnect(context.Background(), 3); err == nil {
		t.Fatal("expected preconnect failure")
	}
	session, found, closed := client.pool.Take()
	if closed || !found {
		t.Fatal("successful preconnect was not retained")
	}
	session.Close()
}

func TestPreconnectTimeout(t *testing.T) {
	dialer := &preconnectDialer{hang: true}
	client, err := NewClient(ClientOptions{PSK: []byte("preconnect-timeout"), Reuse: true, Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err = client.Preconnect(ctx, 1); err == nil {
		t.Fatal("expected timeout")
	}
}
