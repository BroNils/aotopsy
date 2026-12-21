package query

import "encoding/json"

// Daemon response codes. 0 is success; 1, 2 and 3 are the CLI exit codes the
// daemon reports for a failed query (general failure, usage, not found).
const (
	rpcCodeOK       = 0
	rpcCodeFailed   = 1
	rpcCodeUsage    = 2
	rpcCodeNotFound = 3
	// rpcCodeTooLarge means the daemon could not deliver the answer because it
	// exceeds the response limit. It says nothing about the query itself, so
	// the client reports it as a TransportError and the CLI runs locally.
	rpcCodeTooLarge = 4
)

type rpcRequest struct {
	Endpoint string          `json:"endpoint"`
	Body     json.RawMessage `json:"body,omitempty"`
}

type rpcResponse struct {
	Code  int             `json:"code"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// TransportError marks a failure of the daemon channel itself (unreachable or
// untrusted socket, broken or oversized response), as opposed to an error the
// daemon reported about the query. A caller that can run the query locally
// should do so instead of failing.
type TransportError struct{ Err error }

func (e *TransportError) Error() string { return "daemon: " + e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }
