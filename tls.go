package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func (cfg config) tlsConfig() (*tls.Config, error) {
	if cfg.TLSCertFile == "" && cfg.TLSKeyFile == "" {
		return nil, nil
	}
	if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
		return nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must both be set")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Go's default groups prefer X25519MLKEM768 for TLS 1.3 and
		// allow classical key exchange for clients without PQ support.
	}, nil
}

func runHealthcheck(listen string, serverTLS *tls.Config) int {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	scheme := "http"
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	if serverTLS != nil {
		scheme = "https"
		leaf := serverTLS.Certificates[0].Certificate[0]
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			// The healthcheck connects locally, where the certificate's public
			// hostname and system CA roots may be unavailable. Verify the
			// configured leaf certificate directly instead.
			InsecureSkipVerify: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				if !bytes.Equal(state.PeerCertificates[0].Raw, leaf) {
					return errors.New("healthcheck TLS certificate does not match TLS_CERT_FILE")
				}
				return nil
			},
		}
	}
	c := http.Client{Timeout: 3 * time.Second, Transport: transport}
	resp, err := c.Get(scheme + "://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
