package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testTLSFiles(t *testing.T) (string, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"ul.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestTLSConfig(t *testing.T) {
	certFile, keyFile := testTLSFiles(t)
	_, wrongKey := testTLSFiles(t)
	for _, tc := range []struct {
		name, certFile, keyFile string
		wantError               bool
	}{
		{name: "disabled"},
		{name: "certificate only", certFile: certFile, wantError: true},
		{name: "key only", keyFile: keyFile, wantError: true},
		{name: "missing files", certFile: "missing.pem", keyFile: keyFile, wantError: true},
		{name: "mismatched key", certFile: certFile, keyFile: wrongKey, wantError: true},
		{name: "enabled", certFile: certFile, keyFile: keyFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TLS_CERT_FILE", tc.certFile)
			t.Setenv("TLS_KEY_FILE", tc.keyFile)
			cfg, err := loadConfig().tlsConfig()
			if (err != nil) != tc.wantError {
				t.Fatalf("tlsConfig error = %v, want error %v", err, tc.wantError)
			}
			if wantTLS := !tc.wantError && tc.certFile != ""; (cfg != nil) != wantTLS {
				t.Fatalf("TLS enabled = %v, want %v", cfg != nil, wantTLS)
			}
		})
	}
}

func TestTLSKeyExchangeAndHealthcheck(t *testing.T) {
	certFile, keyFile := testTLSFiles(t)
	cfg, err := (config{TLSCertFile: certFile, TLSKeyFile: keyFile}).tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, nil)
	server := httptest.NewUnstartedServer(app.routes())
	server.TLS = cfg
	server.StartTLS()
	defer server.Close()

	for _, tc := range []struct {
		name    string
		groups  []tls.CurveID
		version uint16
		want    tls.CurveID
	}{
		{"hybrid preferred", []tls.CurveID{tls.X25519, tls.X25519MLKEM768}, tls.VersionTLS13, tls.X25519MLKEM768},
		{"classic TLS 1.3", []tls.CurveID{tls.X25519}, tls.VersionTLS13, tls.X25519},
		{"classic TLS 1.2", []tls.CurveID{tls.CurveP256}, tls.VersionTLS12, tls.CurveP256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			transport := &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs: roots, ServerName: "ul.example.test",
				MinVersion: tc.version, MaxVersion: tc.version, CurvePreferences: tc.groups,
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			req, err := http.NewRequest(http.MethodPut, server.URL+"/hello.txt", strings.NewReader("hello"))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.TLS.Version != tc.version || resp.TLS.CurveID != tc.want {
				t.Fatalf("negotiated version %x and group %v, want %x and %v", resp.TLS.Version, resp.TLS.CurveID, tc.version, tc.want)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), server.URL+"/files/") {
				t.Fatalf("upload returned %d %q, err %v", resp.StatusCode, body, err)
			}
		})
	}

	if code := runHealthcheck(server.Listener.Addr().String(), cfg); code != 0 {
		t.Fatalf("HTTPS healthcheck exited %d", code)
	}
	wrongCert, wrongKey := testTLSFiles(t)
	wrongTLS, err := (config{TLSCertFile: wrongCert, TLSKeyFile: wrongKey}).tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if code := runHealthcheck(server.Listener.Addr().String(), wrongTLS); code != 1 {
		t.Fatalf("healthcheck with an unexpected certificate exited %d", code)
	}

	plain := httptest.NewServer(app.routes())
	defer plain.Close()
	if code := runHealthcheck(plain.Listener.Addr().String(), nil); code != 0 {
		t.Fatalf("HTTP healthcheck exited %d", code)
	}
}
