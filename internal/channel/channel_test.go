package channel

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func handshake(t *testing.T, server, client *tls.Config) (serverErr, clientErr error) {
	t.Helper()
	// A loopback socket buffers, so an alert never waits for the other side to read it.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		conn := tls.Server(raw, server)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		err = conn.Handshake()
		if err == nil {
			_, err = io.WriteString(conn, "ok")
		}
		_ = conn.Close()
		done <- err
	}()
	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, client)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	clientErr = conn.Handshake()
	if clientErr == nil {
		buf := make([]byte, 2)
		_, clientErr = io.ReadFull(conn, buf)
	}
	_ = conn.Close()
	return <-done, clientErr
}

func TestEachSideAcceptsOnlyTheCertificateOfItsAttachment(t *testing.T) {
	end := time.Now().Add(time.Hour)
	keys, err := NewKeys("a_one", end)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewKeys("a_two", end)
	server, _ := ServerConfig(keys)
	client, _ := ClientConfig(keys.ServerCert, keys.ClientCert, keys.ClientKey)
	if serr, cerr := handshake(t, server, client); serr != nil || cerr != nil {
		t.Fatalf("the right keys: %v / %v", serr, cerr)
	}
	stranger, _ := ClientConfig(keys.ServerCert, other.ClientCert, other.ClientKey)
	if serr, _ := handshake(t, server, stranger); serr == nil {
		t.Fatal("the broker accepted the client of another attachment")
	}
	impostor, _ := ServerConfig(other)
	if _, cerr := handshake(t, impostor, client); cerr == nil {
		t.Fatal("the client accepted the broker of another attachment")
	}
}

func TestAnEndedAttachmentConnectsNoMore(t *testing.T) {
	keys, err := NewKeys("a_old", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	server, _ := ServerConfig(keys)
	client, _ := ClientConfig(keys.ServerCert, keys.ClientCert, keys.ClientKey)
	if serr, cerr := handshake(t, server, client); serr == nil && cerr == nil {
		t.Fatal("the certificates of an ended attachment still connect")
	}
}
