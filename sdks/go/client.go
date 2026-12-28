package elyvienne

import (
	"bytes"
	"container/list"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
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

type cacheEntry struct {
	key       string
	dek       []byte
	expiresAt time.Time
}

type inflightCall struct {
	done chan struct{}
	dek  []byte
	err  error
}

// Client authorizes and decrypts ELVN v1 payloads in memory via Elyvienne Core.
type Client struct {
	coreURL       string
	clientID      string
	agentPrivKey  ed25519.PrivateKey
	corePubKey    ed25519.PublicKey
	httpClient    *http.Client
	cacheTTL      time.Duration
	cacheCapacity int

	mu        sync.Mutex
	cacheMap  map[string]*list.Element
	cacheList *list.List
	inflight  map[string]*inflightCall
}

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

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
	if cfg.CACertPath != "" {
		caPEM, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, &Error{Code: "INVALID_CONFIG", Message: fmt.Sprintf("Failed to read CACertPath: %v", err), StatusCode: http.StatusBadRequest}
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, &Error{Code: "INVALID_CONFIG", Message: "Invalid CA PEM certificate", StatusCode: http.StatusBadRequest}
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCertPath != "" && cfg.ClientKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
		if err != nil {
			return nil, &Error{Code: "INVALID_CONFIG", Message: fmt.Sprintf("Failed to load client mTLS keypair: %v", err), StatusCode: http.StatusBadRequest}
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = 15 * time.Second
	}
	cacheCap := cfg.CacheCapacity
	if cacheCap <= 0 {
		cacheCap = 1024
	}

	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
	}

	return &Client{
		coreURL:       strings.TrimRight(cfg.CoreURL, "/"),
		clientID:      cfg.ClientID,
		agentPrivKey:  agentPrivKey,
		corePubKey:    ed25519.PublicKey(corePubRaw),
		httpClient:    &http.Client{Timeout: timeout, Transport: transport},
		cacheTTL:      cacheTTL,
		cacheCapacity: cacheCap,
		cacheMap:      make(map[string]*list.Element),
		cacheList:     list.New(),
		inflight:      make(map[string]*inflightCall),
	}, nil
}

// ClearCache zeroizes and evicts all cached DEKs.
func (c *Client) ClearCache() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for elem := c.cacheList.Front(); elem != nil; elem = elem.Next() {
		entry := elem.Value.(*cacheEntry)
		clearBytes(entry.dek)
	}
	c.cacheMap = make(map[string]*list.Element)
	c.cacheList.Init()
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
	return c.postJSON(ctx, "/api/v1/agent/authenticate", reqBody, &out)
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

	c.mu.Lock()
	if dek := c.getCachedLocked(cacheKey); dek != nil {
		c.mu.Unlock()
		return dek, nil
	}
	if call, ok := c.inflight[cacheKey]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.dek, call.err
		case <-ctx.Done():
			return nil, &Error{Code: "CORE_UNAVAILABLE", Message: ctx.Err().Error(), StatusCode: http.StatusServiceUnavailable}
		}
	}

	call := &inflightCall{done: make(chan struct{})}
	c.inflight[cacheKey] = call
	c.mu.Unlock()

	dek, expiresAt, err := c.authorizeWithCore(ctx, hdr)

	c.mu.Lock()
	delete(c.inflight, cacheKey)
	if err == nil {
		c.putCachedLocked(cacheKey, dek, expiresAt)
	}
	call.dek = dek
	call.err = err
	close(call.done)
	c.mu.Unlock()

	return dek, err
}

func (c *Client) getCachedLocked(key string) []byte {
	if c.cacheTTL <= 0 {
		return nil
	}
	elem, ok := c.cacheMap[key]
	if !ok {
		return nil
	}
	entry := elem.Value.(*cacheEntry)
	if !time.Now().Before(entry.expiresAt) {
		clearBytes(entry.dek)
		c.cacheList.Remove(elem)
		delete(c.cacheMap, key)
		return nil
	}
	c.cacheList.MoveToFront(elem)
	cp := make([]byte, len(entry.dek))
	copy(cp, entry.dek)
	return cp
}

func (c *Client) putCachedLocked(key string, dek []byte, coreExpiresAt time.Time) {
	if c.cacheTTL <= 0 {
		return
	}
	effective := time.Now().Add(c.cacheTTL)
	if coreExpiresAt.Before(effective) {
		effective = coreExpiresAt
	}
	if !time.Now().Before(effective) {
		return
	}

	if existing, ok := c.cacheMap[key]; ok {
		entry := existing.Value.(*cacheEntry)
		clearBytes(entry.dek)
		c.cacheList.Remove(existing)
		delete(c.cacheMap, key)
	}

	for c.cacheList.Len() >= c.cacheCapacity {
		oldest := c.cacheList.Back()
		if oldest == nil {
			break
		}
		oldEntry := oldest.Value.(*cacheEntry)
		clearBytes(oldEntry.dek)
		c.cacheList.Remove(oldest)
		delete(c.cacheMap, oldEntry.key)
	}

	dekCopy := make([]byte, len(dek))
	copy(dekCopy, dek)
	elem := c.cacheList.PushFront(&cacheEntry{key: key, dek: dekCopy, expiresAt: effective})
	c.cacheMap[key] = elem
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
	if err := c.postJSON(ctx, "/api/v1/decrypt/authorize", reqBody, &authResp); err != nil {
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
		expiresAt = time.Now().Add(c.cacheTTL)
	}

	return dek, expiresAt, nil
}

type coreErrorBody struct {
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *Client) postJSON(ctx context.Context, path string, body any, out any) error {
	rawBody, err := json.Marshal(body)
	if err != nil {
		return &Error{Code: "INTERNAL", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.coreURL+path, bytes.NewReader(rawBody))
	if err != nil {
		return &Error{Code: "INTERNAL", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return &Error{Code: "CORE_UNAVAILABLE", Message: err.Error(), StatusCode: http.StatusServiceUnavailable}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return &Error{Code: "CORE_UNAVAILABLE", Message: err.Error(), StatusCode: http.StatusServiceUnavailable}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody coreErrorBody
		_ = json.Unmarshal(respBytes, &errBody)
		code := fmt.Sprintf("CORE_HTTP_%d", resp.StatusCode)
		msg := "Core rejected request"
		if errBody.Error != nil {
			if errBody.Error.Code != "" {
				code = errBody.Error.Code
			}
			if errBody.Error.Message != "" {
				msg = errBody.Error.Message
			}
		}
		status := http.StatusForbidden
		if resp.StatusCode == http.StatusUnauthorized {
			status = http.StatusUnauthorized
		}
		return &Error{Code: code, Message: msg, StatusCode: status}
	}

	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return &Error{Code: "CORE_UNAVAILABLE", Message: err.Error(), StatusCode: http.StatusServiceUnavailable}
		}
	}
	return nil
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
