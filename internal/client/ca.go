package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/wire"
)

// CA signs the certificates that the proxy shows for the hosts of its rules. Only the processes that get the
// variables of munikey-client env trust it: Munikey does not change the trust store of the system.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// One key serves each leaf certificate, so a new host costs one signature.
	leafKey *ecdsa.PrivateKey
	now     func() time.Time

	mu    sync.Mutex
	leafs map[string]*tls.Certificate
}

// LoadCA reads the CA of the sandbox from dir, and makes one when there is none.
func LoadCA(dir string) (*CA, error) {
	certFile, keyFile := filepath.Join(dir, wire.CAName), filepath.Join(dir, wire.CAKeyName)
	certPEM, certErr := os.ReadFile(certFile)
	keyPEM, keyErr := os.ReadFile(keyFile)
	if errors.Is(certErr, os.ErrNotExist) || errors.Is(keyErr, os.ErrNotExist) {
		var err error
		if certPEM, keyPEM, err = newCA(); err != nil {
			return nil, err
		}
		if err := writeFile(keyFile, keyPEM, 0o600); err != nil {
			return nil, err
		}
		if err := writeFile(certFile, certPEM, 0o644); err != nil {
			return nil, err
		}
	} else if certErr != nil || keyErr != nil {
		return nil, errors.Join(certErr, keyErr)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("read the CA of the proxy: %w", err)
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the CA of the proxy has no ECDSA key")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, leafKey: leafKey, now: time.Now, leafs: map[string]*tls.Certificate{}}, nil
}

func newCA() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Munikey egress proxy of this sandbox"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

// Leaf gives the certificate that the proxy shows for one host. It keeps each one for a day.
func (ca *CA) Leaf(host string) (*tls.Certificate, error) {
	now := ca.now()
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if leaf, ok := ca.leafs[host]; ok && now.Add(time.Hour).Before(leaf.Leaf.NotAfter) {
		return leaf, nil
	}
	end := now.Add(24 * time.Hour)
	if ca.cert.NotAfter.Before(end) {
		end = ca.cert.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     end,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &ca.leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ca.leafKey, Leaf: leaf}
	ca.leafs[host] = cert
	return cert, nil
}

// The bundles of the system roots, in the places that the common Linux distributions and macOS use.
var systemBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
}

// WriteBundle writes the system roots and the CA into one file, for the tools that read one file of roots. It
// writes nothing when it finds no system roots, because a bundle of the CA alone stops each other HTTPS request.
func WriteBundle(dir string) (bool, error) {
	ca, err := os.ReadFile(filepath.Join(dir, wire.CAName))
	if err != nil {
		return false, err
	}
	for _, path := range systemBundles {
		roots, err := os.ReadFile(path)
		if err != nil || len(roots) == 0 {
			continue
		}
		bundle := append(append(roots, '\n'), ca...)
		return true, writeFile(filepath.Join(dir, wire.BundleName), bundle, 0o644)
	}
	_ = os.Remove(filepath.Join(dir, wire.BundleName))
	return false, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

// writeFile replaces a file in one step, so a reader never sees half of it.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
