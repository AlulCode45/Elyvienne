package elyvienne

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type coreErrorBody struct {
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func buildHTTPClient(cfg Config) (*http.Client, error) {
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

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

func postJSON(ctx context.Context, httpClient *http.Client, baseURL, path string, body any, out any) error {
	rawBody, err := json.Marshal(body)
	if err != nil {
		return &Error{Code: "INTERNAL", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, bytes.NewReader(rawBody))
	if err != nil {
		return &Error{Code: "INTERNAL", Message: err.Error(), StatusCode: http.StatusInternalServerError}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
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
