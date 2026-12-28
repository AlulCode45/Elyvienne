package elyvienne

import (
	"context"
	"net/http"
	"sync"
)

type inflightCall struct {
	done chan struct{}
	val  []byte
	err  error
}

// singleFlight coalesces concurrent cold-cache authorizations for the same key.
type singleFlight struct {
	mu       sync.Mutex
	inflight map[string]*inflightCall
}

func newSingleFlight() *singleFlight {
	return &singleFlight{
		inflight: make(map[string]*inflightCall),
	}
}

func (sf *singleFlight) do(ctx context.Context, key string, fn func() ([]byte, error)) ([]byte, error) {
	sf.mu.Lock()
	if call, ok := sf.inflight[key]; ok {
		sf.mu.Unlock()
		select {
		case <-call.done:
			return call.val, call.err
		case <-ctx.Done():
			return nil, &Error{Code: "CORE_UNAVAILABLE", Message: ctx.Err().Error(), StatusCode: http.StatusServiceUnavailable}
		}
	}

	call := &inflightCall{done: make(chan struct{})}
	sf.inflight[key] = call
	sf.mu.Unlock()

	val, err := fn()

	sf.mu.Lock()
	delete(sf.inflight, key)
	call.val = val
	call.err = err
	close(call.done)
	sf.mu.Unlock()

	return val, err
}
