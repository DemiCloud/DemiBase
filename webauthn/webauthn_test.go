package webauthn

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

const site = "https://idm.example.com"

func options(publicKey string) []byte { return []byte(`{"publicKey":` + publicKey + `}`) }

func TestParse(t *testing.T) {
	req, err := parse("https://IDM.example.com:443/ui/", options(`{"challenge":"AQID","timeout":5000,
		"rpId":"example.com","userVerification":"required",
		"allowCredentials":[{"type":"public-key","id":"BAUG","transports":["usb"]}],
		"extensions":{"uvm":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"type":"webauthn.get","challenge":"AQID","origin":"https://idm.example.com","crossOrigin":false}`
	if string(req.clientData) != want {
		t.Errorf("client data = %s, want %s", req.clientData, want)
	}
	if req.rpID != "example.com" || req.verification != "required" || req.timeout != 5*time.Second {
		t.Errorf("got %+v", req)
	}
	if len(req.allow) != 1 || string(req.allow[0].id) != "\x04\x05\x06" || req.allow[0].transports[0] != "usb" {
		t.Errorf("allow = %+v", req.allow)
	}
}

func TestParseDefaults(t *testing.T) {
	// Padded base64url is accepted.
	req, err := parse("http://localhost:8443", options(`{"challenge":"AQIDBA=="}`))
	if err != nil {
		t.Fatal(err)
	}
	if req.rpID != "localhost" || req.verification != "preferred" || req.timeout != defaultTimeout {
		t.Errorf("got %+v", req)
	}
	if !strings.Contains(string(req.clientData), `"origin":"http://localhost:8443"`) {
		t.Errorf("client data = %s", req.clientData)
	}
}

func TestParseRejects(t *testing.T) {
	ok := `{"challenge":"AQID"}`
	tests := []struct{ name, origin, options string }{
		{"not JSON", site, `nope`},
		{"no publicKey", site, `{}`},
		{"plain http", "http://idm.example.com", string(options(ok))},
		{"no host", "idm.example.com", string(options(ok))},
		{"userinfo", "https://alice@idm.example.com", string(options(ok))},
		{"no challenge", site, string(options(`{}`))},
		{"other site", site, string(options(`{"challenge":"AQID","rpId":"example.org"}`))},
		{"suffix without dot", site, string(options(`{"challenge":"AQID","rpId":"ple.com"}`))},
		{"top-level domain", site, string(options(`{"challenge":"AQID","rpId":"com"}`))},
		{"subdomain of host", site, string(options(`{"challenge":"AQID","rpId":"a.idm.example.com"}`))},
		{"bad credential id", site, string(options(`{"challenge":"AQID","allowCredentials":[{"type":"public-key","id":"!"}]}`))},
		{"unknown credential type", site, string(options(`{"challenge":"AQID","allowCredentials":[{"type":"x","id":"AQID"}]}`))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parse(tc.origin, []byte(tc.options)); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestEncode(t *testing.T) {
	r := result{id: []byte{0xfb, 0xff}, authData: []byte{1}, signature: []byte{2}}
	got, err := r.encode([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":"-_8","rawId":"-_8","type":"public-key","response":{"authenticatorData":"AQ",` +
		`"clientDataJSON":"e30","signature":"Ag","userHandle":null},"extensions":{}}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	r.userHandle = []byte{3}
	got, err = r.encode([]byte("{}"))
	if err != nil || !json.Valid(got) || !strings.Contains(string(got), `"userHandle":"Aw"`) {
		t.Errorf("got %s, %v", got, err)
	}
}

func TestGet(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A canceled context never opens a prompt.
	if _, err := Get(ctx, site, options(`{"challenge":"AQID"}`)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: err = %v", err)
	}
	// Windows and Linux would reach for real hardware.
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		return
	}
	if Available() {
		t.Error("Available on " + runtime.GOOS)
	}
	_, err := Get(context.Background(), site, options(`{"challenge":"AQID"}`))
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("err = %v, want ErrUnsupported", err)
	}
}
