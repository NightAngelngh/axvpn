// Isolated QEMU fixture; never part of a production image.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if os.Getenv("AXVPN_SYSTEM_LAB") != "1" {
		os.Exit(2)
	}
	if b, _ := os.ReadFile("/etc/axvpn-system-lab"); string(b) != "qemu-isolated\n" {
		os.Exit(2)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AxVPN isolated test only"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("192.0.2.2"), net.ParseIP("127.0.0.1")}}
	cert, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	rawKey, _ := x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile("/tmp/lab-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600)
	os.WriteFile("/tmp/lab-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey}), 0600)
	udp, err := net.ListenPacket("udp", "127.0.0.1:1053")
	if err != nil {
		panic(err)
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, a, e := udp.ReadFrom(b)
			if e != nil {
				return
			}
			if n < 12 {
				continue
			}
			reply := append([]byte{}, b[:n]...)
			reply[2] |= 128
			reply[3] = 128
			binary.BigEndian.PutUint16(reply[6:8], 1)
			reply = append(reply, 192, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 93, 184, 216, 34)
			udp.WriteTo(reply, a)
		}
	}()
	server := &http.Server{Addr: ":9443", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(204)
		} else {
			w.Write([]byte("lab-ok"))
		}
	}), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if err := server.ListenAndServeTLS("/tmp/lab-ca.pem", "/tmp/lab-key.pem"); err != nil {
		panic(err)
	}
}
