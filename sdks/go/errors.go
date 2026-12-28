package elyvienne

import "fmt"

// Error represents a structured Elyvienne authorization, transport, or decryption error.
type Error struct {
	Code       string
	Message    string
	StatusCode int
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}
