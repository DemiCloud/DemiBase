package httpclient

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	c := New(0)
	c.Transport.(*http.Transport).ResponseHeaderTimeout = 50 * time.Millisecond
	if _, err := c.Get(srv.URL); err == nil {
		t.Error("no header timeout")
	}
	if _, err := New(50 * time.Millisecond).Get(srv.URL); err == nil {
		t.Error("no overall timeout")
	}
}
