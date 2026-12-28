package elyvienne

import "context"

// Decryptor defines the minimal interface for in-memory decryption consumers (middleware, handlers, tests).
type Decryptor interface {
	DecryptFile(ctx context.Context, encPath, expectedResourceID string) ([]byte, error)
	DecryptBytes(ctx context.Context, encData []byte, expectedResourceID string) ([]byte, error)
	ClearCache()
}
