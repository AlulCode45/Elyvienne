package elyvienne

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

const transportHKDFInfo = "elyvienne-v1-dek-transport"

// Config configures an Elyvienne v2 Go Client.
type Config struct {
	CoreURL            string
	ClientID           string
	AgentSigningKeyHex string
	CorePublicKeyHex   string
	CACertPath         string
	ClientCertPath     string
	ClientKeyPath      string
	Timeout            time.Duration
	CacheTTL           time.Duration
	CacheCapacity      int
}

// Client authorizes and decrypts ELVN v1 payloads in memory via Elyvienne Core.
type Client struct {
	coreURL      string
	clientID     string
	agentPrivKey ed25519.PrivateKey
	corePubKey   ed25519.PublicKey
	httpClient   *http.Client
	cache        *dekCache
	flight       *singleFlight
}

var _ Decryptor = (*Client)(nil)

// NewClient constructs a new Elyvienne Client with optional TLS 1.3 mTLS configuration.
func NewClient(cfg Config) (*Client, error) {
	if cfg.CoreURL == "" || cfg.ClientID == "" || cfg.AgentSigningKeyHex == "" || cfg.CorePublicKeyHex == "" {
		return nil, &Error{Code: "INVALID_CONFIG", Message: "Missing required Client configuration", StatusCode: http.StatusBadRequest}
	}

	seed, err := hex.DecodeString(strings.TrimSpace(cfg.AgentSigningKeyHex))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, &Error{Code: "INVALID_CONFIG", Message: "AgentSigningKeyHex must be 32-byte hex", StatusCode: http.StatusBadRequest}
	}
	agentPrivKey := ed25519.NewKeyFromSeed(seed)
	clearBytes(seed)

	corePubRaw, err := hex.DecodeString(strings.TrimSpace(cfg.CorePublicKeyHex))
	if err != nil || len(corePubRaw) != ed25519.PublicKeySize {
		return nil, &Error{Code: "INVALID_CONFIG", Message: "CorePublicKeyHex must be 32-byte hex", StatusCode: http.StatusBadRequest}
	}

	httpClient, err := buildHTTPClient(cfg)
	if err != nil {
		return nil, err
	}

	cacheTTL := cfg.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = 15 * time.Second
	}

	return &Client{
		coreURL:      strings.TrimRight(cfg.CoreURL, "/"),
		clientID:     cfg.ClientID,
		agentPrivKey: agentPrivKey,
		corePubKey:   ed25519.PublicKey(corePubRaw),
		httpClient:   httpClient,
		cache:        newDEKCache(cfg.CacheCapacity, cacheTTL),
		flight:       newSingleFlight(),
	}, nil
}

// ClearCache zeroizes and evicts all cached DEKs.
func (c *Client) ClearCache() {
	c.cache.clear()
}

// Authenticate verifies this client's Ed25519 identity with Elyvienne Core.
func (c *Client) Authenticate(ctx context.Context) error {
	requestID, err := randomUUIDv4()
	if err != nil {
		return err
	}
	timestamp := time.Now().Unix()
	payload := fmt.Sprintf("POST|/api/v1/agent/authenticate|%s|%s|%d", c.clientID, requestID, timestamp)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(c.agentPrivKey, []byte(payload)))

	reqBody := map[string]any{
		"client_id":  c.clientID,
		"request_id": requestID,
		"timestamp":  timestamp,
		"signature":  sig,
	}
	var out map[string]any
	return postJSON(ctx, c.httpClient, c.coreURL, "/api/v1/agent/authenticate", reqBody, &out)
}

// DecryptFile reads an .enc file and decrypts it in memory.
func (c *Client) DecryptFile(ctx context.Context, encPath, expectedResourceID string) ([]byte, error) {
	encData, err := os.ReadFile(encPath)
	if err != nil {
		return nil, &Error{Code: "FILE_NOT_FOUND", Message: fmt.Sprintf("Encrypted file not found: %s", encPath), StatusCode: http.StatusNotFound}
	}
	return c.DecryptBytes(ctx, encData, expectedResourceID)
}

// DecryptBytes verifies header binding, authorizes the DEK with Core (using SingleFlight + cache), and decrypts in memory.
func (c *Client) DecryptBytes(ctx context.Context, encData []byte, expectedResourceID string) ([]byte, error) {
	hdr, _, err := DecodeEncHeader(encData)
	if err != nil {
		return nil, &Error{Code: "DECRYPTION_FAILED", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}
	if hdr.ClientID != c.clientID {
		return nil, &Error{Code: "CLIENT_ID_MISMATCH", Message: "Encrypted resource belongs to a different client", StatusCode: http.StatusForbidden}
	}
	if expectedResourceID != "" && hdr.ResourceID != expectedResourceID {
		return nil, &Error{Code: "RESOURCE_ID_MISMATCH", Message: "Encrypted resource metadata does not match expected path", StatusCode: http.StatusForbidden}
	}

	dek, err := c.getOrAuthorizeDEK(ctx, hdr)
	if err != nil {
		return nil, err
	}
	pt, err := DecryptEncBytes(encData, dek)
	if err != nil {
		return nil, &Error{Code: "DECRYPTION_FAILED", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}
	return pt, nil
}

func (c *Client) getOrAuthorizeDEK(ctx context.Context, hdr *EncHeader) ([]byte, error) {
	wrappedHash := sha256.Sum256(hdr.WrappedDEK)
	cacheKey := fmt.Sprintf("%s|%s|%d|%x", hdr.ClientID, hdr.ResourceID, hdr.KeyVersion, wrappedHash)

	if dek := c.cache.get(cacheKey); dek != nil {
		return dek, nil
	}

	return c.flight.do(ctx, cacheKey, func() ([]byte, error) {
		if dek := c.cache.get(cacheKey); dek != nil {
			return dek, nil
		}
		dek, expiresAt, err := c.authorizeWithCore(ctx, hdr)
		if err != nil {
			return nil, err
		}
		c.cache.put(cacheKey, dek, expiresAt)
		return dek, nil
	})
}

type authorizeResponse struct {
	Authorized          bool   `json:"authorized"`
	AuthorizationID     string `json:"authorization_id"`
	ExpiresAt           string `json:"expires_at"`
	CoreEphemeralPubKey string `json:"core_ephemeral_pubkey"`
	TransportWrappedDEK string `json:"transport_wrapped_dek"`
	CoreSignature       string `json:"core_signature"`
}

func (c *Client) authorizeWithCore(ctx context.Context, hdr *EncHeader) ([]byte, time.Time, error) {
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, time.Time{}, &Error{Code: "INTERNAL", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}

	requestID, err := randomUUIDv4()
	if err != nil {
		return nil, time.Time{}, err
	}
	timestamp := time.Now().Unix()
	wrappedDEKB64 := base64.StdEncoding.EncodeToString(hdr.WrappedDEK)
	agentEphB64 := base64.StdEncoding.EncodeToString(ephPriv.PublicKey().Bytes())

	reqPayload := fmt.Sprintf(
		"POST|/api/v1/decrypt/authorize|%s|%s|%d|%s|%s|%s|%d",
		c.clientID, hdr.ResourceID, hdr.KeyVersion, wrappedDEKB64, agentEphB64, requestID, timestamp,
	)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(c.agentPrivKey, []byte(reqPayload)))

	reqBody := map[string]any{
		"client_id":              c.clientID,
		"resource_id":            hdr.ResourceID,
		"key_version":            hdr.KeyVersion,
		"wrapped_dek":            wrappedDEKB64,
		"agent_ephemeral_pubkey": agentEphB64,
		"request_id":             requestID,
		"timestamp":              timestamp,
		"signature":              sig,
	}

	var authResp authorizeResponse
	if err := postJSON(ctx, c.httpClient, c.coreURL, "/api/v1/decrypt/authorize", reqBody, &authResp); err != nil {
		return nil, time.Time{}, err
	}
	if !authResp.Authorized {
		return nil, time.Time{}, &Error{Code: "AUTHORIZATION_DENIED", Message: "Core denied decryption", StatusCode: http.StatusForbidden}
	}

	respPayload := fmt.Sprintf(
		"ELVN_AUTH_RESP_V1|%s|%s|%s|%d|%s|%s|%s|%s",
		authResp.AuthorizationID, c.clientID, hdr.ResourceID, hdr.KeyVersion, requestID,
		authResp.ExpiresAt, authResp.CoreEphemeralPubKey, authResp.TransportWrappedDEK,
	)
	coreSig, err := base64.StdEncoding.DecodeString(authResp.CoreSignature)
	if err != nil || !ed25519.Verify(c.corePubKey, []byte(respPayload), coreSig) {
		return nil, time.Time{}, &Error{Code: "CORE_UNAVAILABLE", Message: "Core response Ed25519 signature verification failed", StatusCode: http.StatusServiceUnavailable}
	}

	coreEphRaw, err := base64.StdEncoding.DecodeString(authResp.CoreEphemeralPubKey)
	if err != nil {
		return nil, time.Time{}, &Error{Code: "CORE_UNAVAILABLE", Message: "Invalid core_ephemeral_pubkey", StatusCode: http.StatusServiceUnavailable}
	}
	coreEphPub, err := ecdh.X25519().NewPublicKey(coreEphRaw)
	if err != nil {
		return nil, time.Time{}, &Error{Code: "CORE_UNAVAILABLE", Message: "Invalid X25519 core_ephemeral_pubkey", StatusCode: http.StatusServiceUnavailable}
	}

	sharedSecret, err := ephPriv.ECDH(coreEphPub)
	if err != nil {
		return nil, time.Time{}, &Error{Code: "DECRYPTION_FAILED", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}
	defer clearBytes(sharedSecret)

	saltInput := fmt.Sprintf("%s|%s|%s", c.clientID, hdr.ResourceID, requestID)
	salt := sha256.Sum256([]byte(saltInput))
	transportKEK := hkdfSHA256(sharedSecret, salt[:], []byte(transportHKDFInfo), 32)
	defer clearBytes(transportKEK)

	transportWrapped, err := base64.StdEncoding.DecodeString(authResp.TransportWrappedDEK)
	if err != nil {
		return nil, time.Time{}, &Error{Code: "DECRYPTION_FAILED", Message: "Invalid transport_wrapped_dek base64", StatusCode: http.StatusInternalServerError}
	}

	dek, err := UnwrapAES256KW(transportKEK, transportWrapped)
	if err != nil {
		return nil, time.Time{}, &Error{Code: "DECRYPTION_FAILED", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}

	expiresAt, err := time.Parse(time.RFC3339Nano, authResp.ExpiresAt)
	if err != nil {
		expiresAt = time.Now().Add(c.cache.ttl)
	}

	return dek, expiresAt, nil
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", &Error{Code: "INTERNAL", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
