// Package httpclient makes HTTP clients that do not wait forever for a server.
package httpclient

import (
	"net/http"
	"time"
)

// headerTimeout is how long a server has to start its response.
const headerTimeout = 30 * time.Second

// New returns a client with http.DefaultTransport's connect and TLS timeouts
// and a 30 second wait for response headers. overall limits a whole request,
// body included; zero means no limit, which suits large downloads but lets a
// server that stops mid-body hang the caller unless the request has a context
// deadline. A server slower than 30 seconds to answer needs a larger
// Transport.(*http.Transport).ResponseHeaderTimeout.
func New(overall time.Duration) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = headerTimeout
	return &http.Client{Transport: t, Timeout: overall}
}
