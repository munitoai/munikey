// Package channel makes the keys of one attachment, and the TLS of its channel. Each side accepts only the one
// certificate that the attachment made for the other side, so an SSH server that ends SSH at its edge sees only
// encrypted bytes.
package channel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

// ServerName is the name in the broker's certificate.
const ServerName = "munito-broker"

// Keys are the PEM certificates and keys of one attachment.
type Keys struct {
	ServerCert string `json:"server_cert"`
	ServerKey  string `json:"-"`
	ClientCert string `json:"client_cert"`
	ClientKey  string `json:"client_key"`
}

// NewKeys makes two self-signed Ed25519 certificates that end at notAfter.
func NewKeys(id string, notAfter time.Time) (Keys, error) {
	serverCert, serverKey, err := selfSigned(ServerName, id, notAfter, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return Keys{}, err
	}
	clientCert, clientKey, err := selfSigned("munito-broker-client", id, notAfter, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return Keys{}, err
	}
	return Keys{ServerCert: serverCert, ServerKey: serverKey, ClientCert: clientCert, ClientKey: clientKey}, nil
}

func selfSigned(name, id string, notAfter time.Time, usage x509.ExtKeyUsage) (certPEM, keyPEM string, err error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name, OrganizationalUnit: []string{id}},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}

// ServerConfig is the broker's side: it shows its certificate, and it accepts only the client certificate.
func ServerConfig(k Keys) (*tls.Config, error) {
	cert, err := tls.X509KeyPair([]byte(k.ServerCert), []byte(k.ServerKey))
	if err != nil {
		return nil, err
	}
	pool, want, err := only(k.ClientCert)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// The pool holds the one client certificate of this attachment, so the standard check accepts nothing else.
		ClientAuth:            tls.RequireAndVerifyClientCert,
		ClientCAs:             pool,
		VerifyPeerCertificate: pinned(want),
	}, nil
}

// ClientConfig is the sandbox's side: it shows the client certificate, and it accepts only the broker's.
func ClientConfig(serverCert, clientCert, clientKey string) (*tls.Config, error) {
	cert, err := tls.X509KeyPair([]byte(clientCert), []byte(clientKey))
	if err != nil {
		return nil, err
	}
	pool, want, err := only(serverCert)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ServerName:   ServerName,
		// The pool holds the one broker certificate of this attachment, and no authority.
		RootCAs:               pool,
		VerifyPeerCertificate: pinned(want),
	}, nil
}

// only makes a pool of one certificate. Go trusts a certificate that is itself in the pool, so a self-signed
// certificate of an attachment passes the standard check, and every other certificate fails it.
func only(certPEM string) (*x509.CertPool, []byte, error) {
	raw, err := der(certPEM)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, raw, nil
}

// pinned checks again, after the standard check, that the other side shows exactly the expected certificate.
func pinned(want []byte) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 || !bytes.Equal(raw[0], want) {
			return errors.New("channel: the other side shows a certificate that this attachment did not make")
		}
		return nil
	}
}

func der(certPEM string) ([]byte, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("channel: not a PEM certificate")
	}
	return block.Bytes, nil
}
