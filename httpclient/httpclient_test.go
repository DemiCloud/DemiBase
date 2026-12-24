package httpclient

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	c := New(0)
	c.Transport.(*http.Transport).ResponseHeaderTimeout = 50 * time.Millisecond
	if resp, err := c.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("no header timeout")
	}
	if resp, err := New(50 * time.Millisecond).Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("no overall timeout")
	}
}
