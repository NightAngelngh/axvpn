package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func panelCertificate(dir string) (tls.Certificate, error) {
	// With missing storage, use an ephemeral certificate, never write to an
	// accidental rootfs /data. Existing operator certificates are preserved.
	validData := verifyDataMount(dir) == nil
	if validData {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "panel.crt"), filepath.Join(dir, "panel.key"))
		if err == nil {
			return cert, nil
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "AxVPN local panel"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost", "axvpn.local"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if addresses, err := net.InterfaceAddrs(); err == nil {
		for _, address := range addresses {
			if n, ok := address.(*net.IPNet); ok && !n.IP.IsUnspecified() {
				tpl.IPAddresses = append(tpl.IPAddresses, n.IP)
			}
		}
	}
	for _, name := range strings.Split(os.Getenv("AXVPN_TLS_NAMES"), ",") {
		name = strings.TrimSpace(name)
		if ip := net.ParseIP(name); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if hostOK(name) {
			tpl.DNSNames = append(tpl.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	if validData {
		if err = atomicFile(filepath.Join(dir, "panel.key"), keyPEM); err == nil {
			_ = atomicFile(filepath.Join(dir, "panel.crt"), certPEM)
		}
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}
