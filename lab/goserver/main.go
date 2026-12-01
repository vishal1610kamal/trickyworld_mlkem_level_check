// A local Go crypto/tls server or client, for testing pqlevel and the Go advice it prints.
//
//	go run ./lab/goserver -listen 127.0.0.1:0 [-curves SecP384r1MLKEM1024,X25519MLKEM768]
//	go run ./lab/goserver -connect 127.0.0.1:18444 [-curves SecP384r1MLKEM1024]
//
// The server prints "ready <addr>" and then one "group <name>" line per handshake. The client prints the
// group it negotiated. An empty -curves keeps Go's defaults. Certificates are made up at start-up.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

var names = map[string]tls.CurveID{
	"X25519MLKEM768":     tls.X25519MLKEM768,
	"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"x25519":             tls.X25519,
	"secp256r1":          tls.CurveP256,
	"secp384r1":          tls.CurveP384,
	"secp521r1":          tls.CurveP521,
}

func curves(list string) []tls.CurveID {
	var out []tls.CurveID
	for _, n := range strings.Split(list, ",") {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		id, ok := names[n]
		if !ok {
			fmt.Fprintln(os.Stderr, "unknown curve", n)
			os.Exit(2)
		}
		out = append(out, id)
	}
	return out
}

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	listen := flag.String("listen", "", "serve on this address")
	connect := flag.String("connect", "", "connect to this address as a client")
	list := flag.String("curves", "", "comma-separated CurvePreferences")
	flag.Parse()
	cfg := &tls.Config{CurvePreferences: curves(*list), MinVersion: tls.VersionTLS12}
	if *listen != "" {
		cfg.Certificates = []tls.Certificate{selfSigned()}
		ln, err := tls.Listen("tcp", *listen, cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("ready", ln.Addr())
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := c.(*tls.Conn)
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if err := tc.Handshake(); err == nil {
					fmt.Println("group", tc.ConnectionState().CurveID)
				} else {
					fmt.Println("handshake error:", err)
				}
			}(c)
		}
	}
	cfg.InsecureSkipVerify = true // a made-up local certificate; only the key exchange is under test
	c, err := tls.Dial("tcp", *connect, cfg)
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	defer c.Close()
	fmt.Println("group", c.ConnectionState().CurveID)
}
