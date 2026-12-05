// Command pqpeer completes one QUIC handshake against minip2p-quic with
// X25519MLKEM768 as the only TLS key-exchange group and reports the group
// Go's crypto/tls negotiated.
//
// Usage:
//
//	pqpeer dial <host:port>
//	pqpeer listen <cert-der-hex> <pkcs8-key-hex>
//
// dial connects with ALPN h3 to a WebTransport-serving socket; listen serves
// ALPN libp2p with the given certificate, prints "listening <port>", and
// accepts one connection. Both print "group <name>" once the handshake
// completes and exit non-zero unless it is X25519MLKEM768.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/quic-go/quic-go"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pqpeer:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch {
	case len(args) == 2 && args[0] == "dial":
		return dial(ctx, args[1])
	case len(args) == 3 && args[0] == "listen":
		return listen(ctx, args[1], args[2])
	default:
		return fmt.Errorf("usage: pqpeer dial <host:port> | pqpeer listen <cert-hex> <key-hex>")
	}
}

func baseConfig(alpn string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:         []string{alpn},
		InsecureSkipVerify: true,
	}
}

func report(state tls.ConnectionState) error {
	fmt.Println("group", state.CurveID)
	if state.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("negotiated %v, not X25519MLKEM768", state.CurveID)
	}
	return nil
}

func dial(ctx context.Context, addr string) error {
	conn, err := quic.DialAddr(ctx, addr, baseConfig("h3"), &quic.Config{})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	return report(conn.ConnectionState().TLS)
}

func listen(ctx context.Context, certHex, keyHex string) error {
	certDER, err := hex.DecodeString(certHex)
	if err != nil {
		return err
	}
	keyDER, err := hex.DecodeString(keyHex)
	if err != nil {
		return err
	}
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return err
	}
	config := baseConfig("libp2p")
	config.Certificates = []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}}
	config.ClientAuth = tls.RequireAnyClientCert
	listener, err := quic.ListenAddr("127.0.0.1:0", config, &quic.Config{})
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println("listening", listener.Addr().(*net.UDPAddr).Port)
	conn, err := listener.Accept(ctx)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	return report(conn.ConnectionState().TLS)
}
