package elyvienne

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// MiddlewareOptions configures HTTPMiddleware for serving encrypted assets in memory.
type MiddlewareOptions struct {
	RootDir     string
	SPAFallback string
}

// HTTPMiddleware returns an http.Handler (compatible with net/http, Chi, Echo, and Gin's gin.WrapH)
// that decrypts .enc files on demand in memory and fails closed on authorization errors.
func HTTPMiddleware(client Decryptor, opts MiddlewareOptions) http.Handler {
	rootAbs, _ := filepath.Abs(opts.RootDir)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		resourceID, ok := normalizeResourceID(r.URL.Path)
		if !ok {
			http.Error(w, "Invalid path", http.StatusBadRequest)
			return
		}

		encPath, found := resolveEncPath(rootAbs, resourceID)
		targetID := resourceID

		if !found && opts.SPAFallback != "" {
			if fallbackID, ok := normalizeResourceID(opts.SPAFallback); ok {
				if fbPath, fbFound := resolveEncPath(rootAbs, fallbackID); fbFound {
					encPath = fbPath
					targetID = fallbackID
					found = true
				}
			}
		}

		if !found {
			http.NotFound(w, r)
			return
		}

		pt, err := client.DecryptFile(r.Context(), encPath, targetID)
		if err != nil {
			status := http.StatusServiceUnavailable
			code := "INTERNAL"
			var elvErr *Error
			if errors.As(err, &elvErr) {
				status = elvErr.StatusCode
				code = elvErr.Code
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{
					"code":    code,
					"message": err.Error(),
				},
			})
			return
		}

		ctype := mime.TypeByExtension(path.Ext(targetID))
		if ctype == "" {
			ctype = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Length", strconv.Itoa(len(pt)))
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(pt)
		}
	})
}

func normalizeResourceID(rawPath string) (string, bool) {
	if strings.ContainsRune(rawPath, '\x00') {
		return "", false
	}
	clean := strings.ReplaceAll(rawPath, "\\", "/")
	var segs []string
	for _, seg := range strings.Split(strings.TrimLeft(clean, "/"), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", false
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return "/index.html", true
	}
	joined := strings.Join(segs, "/")
	joined = strings.TrimSuffix(joined, ".enc")
	return "/" + joined, true
}

func resolveEncPath(rootAbs, resourceID string) (string, bool) {
	rel := strings.TrimLeft(resourceID, "/")
	candidate := filepath.Join(rootAbs, filepath.FromSlash(rel)+".enc")
	if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
		return candidate, true
	}
	indexCandidate := filepath.Join(rootAbs, filepath.FromSlash(rel), "index.html.enc")
	if st, err := os.Stat(indexCandidate); err == nil && !st.IsDir() {
		return indexCandidate, true
	}
	return "", false
}
