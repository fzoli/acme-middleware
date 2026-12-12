package acmeserver

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// Problem is an RFC 7807 problem document with an ACME error type (RFC 8555 section 6.7).
type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
	Status int    `json:"status"`
}

func (p *Problem) Error() string { return fmt.Sprintf("%s: %s", p.Type, p.Detail) }

const errNS = "urn:ietf:params:acme:error:"

func problem(status int, typ, format string, args ...any) *Problem {
	return &Problem{Type: errNS + typ, Detail: fmt.Sprintf(format, args...), Status: status}
}

func malformed(format string, args ...any) *Problem {
	return problem(http.StatusBadRequest, "malformed", format, args...)
}

func unauthorized(format string, args ...any) *Problem {
	return problem(http.StatusForbidden, "unauthorized", format, args...)
}

func badNonce() *Problem {
	return problem(http.StatusBadRequest, "badNonce", "JWS has an invalid anti-replay nonce")
}

func notFound() *Problem { return malformed("resource not found") }

func serverInternal(format string, args ...any) *Problem {
	return problem(http.StatusInternalServerError, "serverInternal", format, args...)
}

func writeProblem(w http.ResponseWriter, p *Problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
