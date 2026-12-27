// cairnd runs one Cairn storage replica on an HTTP listener.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"cairn.local/store/internal/replica"
)

func loadKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 64 {
		if decoded, derr := hex.DecodeString(string(raw)); derr == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("WAL key file must contain exactly 32 raw bytes or 64 hex characters, got %d bytes", len(raw))
	}
	return raw, nil
}

func main() {
	id := flag.String("id", "replica-1", "replica ID")
	dataDir := flag.String("data", "./data/replica-1", "replica data directory")
	listen := flag.String("listen", "127.0.0.1:7401", "HTTP listen address")
	gatewayPubHex := flag.String("gateway-pub", "", "hex ed25519 gateway public key")
	leasePubHex := flag.String("lease-pub", "", "hex ed25519 lease-authority public key")
	walKeyFile := flag.String("wal-key-file", "", "file containing the replica WAL authentication key")
	flag.Parse()

	gatewayPub, err := hex.DecodeString(*gatewayPubHex)
	if err != nil || len(gatewayPub) != ed25519.PublicKeySize {
		log.Fatalf("cairnd: -gateway-pub must be 32-byte ed25519 public key in hex")
	}
	leasePub, err := hex.DecodeString(*leasePubHex)
	if err != nil || len(leasePub) != ed25519.PublicKeySize {
		log.Fatalf("cairnd: -lease-pub must be 32-byte ed25519 public key in hex")
	}
	if *walKeyFile == "" {
		log.Fatalf("cairnd: -wal-key-file is required")
	}
	walKey, err := loadKey(*walKeyFile)
	if err != nil {
		log.Fatalf("cairnd: %v", err)
	}
	node, err := replica.New(replica.Config{
		ID:         *id,
		DataDir:    *dataDir,
		GatewayPub: gatewayPub,
		LeasePub:   leasePub,
		WALKey:     walKey,
	})
	if err != nil {
		log.Fatalf("cairnd: %v", err)
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           node.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	log.Printf("cairnd: replica %s listening on %s (data=%s)", *id, *listen, *dataDir)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("cairnd: %v", err)
		os.Exit(1)
	}
	if err := node.Close(); err != nil {
		log.Printf("cairnd: close: %v", err)
		os.Exit(1)
	}
}
