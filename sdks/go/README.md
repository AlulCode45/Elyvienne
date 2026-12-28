# Elyvienne Go SDK (`github.com/AlulCode45/Elyvienne/sdks/go`)

Pure Go SDK (no CGO required) for **Elyvienne v2**, implementing the `ELVN` v1 binary format (`AES-256-GCM` & `ChaCha20-Poly1305`), RFC 3394 `AES-256-KW` transport unwrapping, ephemeral `X25519 + HKDF-SHA-256`, `Ed25519` canonical signing, `SingleFlight`, bounded LRU DEK cache, and `net/http` middleware.

## Installation

```bash
go get github.com/AlulCode45/Elyvienne/sdks/go
```

## Quick Start

```go
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	elyvienne "github.com/AlulCode45/Elyvienne/sdks/go"
)

func main() {
	client, err := elyvienne.NewClient(elyvienne.Config{
		CoreURL:            "https://core.example.com:8443",
		ClientID:           "my_go_app",
		AgentSigningKeyHex: os.Getenv("ELYVIENNE_AGENT_SIGNING_KEY_HEX"),
		CorePublicKeyHex:   os.Getenv("ELYVIENNE_CORE_PUBLIC_KEY_HEX"),
		CACertPath:         "/etc/elyvienne/ca.pem",
		ClientCertPath:     "/etc/elyvienne/client.crt",
		ClientKeyPath:      "/etc/elyvienne/client.key",
		CacheTTL:           15 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Direct in-memory decryption
	data, err := client.DecryptFile(context.Background(), "/app/encrypted/secret.json.enc", "/secret.json")
	if err != nil {
		log.Fatal(err)
	}
	_ = data

	// net/http middleware (also works with Gin via gin.WrapH)
	handler := elyvienne.HTTPMiddleware(client, elyvienne.MiddlewareOptions{
		RootDir:     "/app/encrypted/public",
		SPAFallback: "/index.html",
	})
	log.Fatal(http.ListenAndServe(":8080", handler))
}
```
