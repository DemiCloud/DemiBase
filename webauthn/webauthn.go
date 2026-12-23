// Package webauthn signs in with a passkey or security key. Only assertion
// (sign-in) is supported. Windows uses the system's own prompt; Linux has
// none, so it talks to a USB security key directly.
package webauthn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ErrCanceled is returned when the user dismisses the system prompt, or
// refuses on the key.
var ErrCanceled = errors.New("webauthn: canceled by the user")

// Errors that only Linux returns; Windows handles these in its own prompt.
var (
	ErrNoKey        = errors.New("webauthn: no FIDO2 security key is plugged in")
	ErrManyKeys     = errors.New("webauthn: leave only one security key plugged in")
	ErrNoCredential = errors.New("webauthn: the security key has no credential for this account")
	ErrPINRequired  = errors.New("webauthn: the security key's PIN is needed")
	ErrNoPIN        = errors.New("webauthn: the security key has no PIN set")
	ErrPINBlocked   = errors.New("webauthn: PIN blocked; unplug the key and try again, or reset it")
)

// Prompts are how GetWith talks to the user on Linux. Windows ignores them.
// Both are called from GetWith's goroutine and may be nil.
type Prompts struct {
	// PIN returns the key's PIN. retries is how many attempts are left; it is
	// called again after a wrong PIN. An error ends the sign-in.
	PIN func(ctx context.Context, retries int) (string, error)
	// Touch says that the key is waiting to be touched.
	Touch func()
}

const defaultTimeout = 2 * time.Minute

// Available reports whether Get can work on this system. It does not say
// whether the user has a passkey or security key.
func Available() bool { return available() }

// Get asks the user to sign the server's challenge.
//
// origin is the URL of the server the program is talking to, such as
// "https://idm.example.com". It must come from the program's own settings,
// never from the server: the relying party ID in options is checked against
// it. options is the server's JSON RequestChallengeResponse. The result is a
// JSON PublicKeyCredential. Extensions in options are ignored.
//
// Canceling ctx closes the prompt. Elsewhere than on Windows and Linux the
// error wraps errors.ErrUnsupported.
//
// On Linux, Get cannot ask for a PIN: use GetWith.
func Get(ctx context.Context, origin string, options []byte) ([]byte, error) {
	return GetWith(ctx, origin, options, Prompts{})
}

// GetWith is Get with prompts for the systems that have none of their own.
func GetWith(ctx context.Context, origin string, options []byte, prompts Prompts) ([]byte, error) {
	req, err := parse(origin, options)
	if err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res, err := assert(ctx, req, prompts)
	if err != nil {
		return nil, err
	}
	return res.encode(req.clientData)
}

// request is a checked sign-in request.
type request struct {
	rpID         string
	clientData   []byte
	allow        []credential
	verification string // "required", "preferred" or "discouraged"
	timeout      time.Duration
}

type credential struct {
	id         []byte
	transports []string
}

// result is what the authenticator returned.
type result struct {
	id, authData, signature, userHandle []byte
}

func parse(origin string, options []byte) (request, error) {
	var in struct {
		PublicKey *struct {
			Challenge        string `json:"challenge"`
			Timeout          uint32 `json:"timeout"`
			RPID             string `json:"rpId"`
			UserVerification string `json:"userVerification"`
			AllowCredentials []struct {
				Type       string   `json:"type"`
				ID         string   `json:"id"`
				Transports []string `json:"transports"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &in); err != nil {
		return request{}, fmt.Errorf("options: %w", err)
	}
	pk := in.PublicKey
	if pk == nil {
		return request{}, errors.New("options have no publicKey")
	}

	origin, host, err := parseOrigin(origin)
	if err != nil {
		return request{}, err
	}
	req := request{rpID: pk.RPID, verification: pk.UserVerification, timeout: defaultTimeout}
	if req.rpID == "" {
		req.rpID = host
	}
	if !rpMatches(req.rpID, host) {
		return request{}, fmt.Errorf("relying party %q does not belong to %q", req.rpID, host)
	}
	switch req.verification {
	case "required", "preferred", "discouraged":
	default:
		req.verification = "preferred"
	}
	if pk.Timeout > 0 {
		req.timeout = time.Duration(pk.Timeout) * time.Millisecond
	}

	challenge, err := decode(pk.Challenge)
	if err != nil || len(challenge) == 0 {
		return request{}, errors.New("challenge is missing or not base64url")
	}
	for _, c := range pk.AllowCredentials {
		if c.Type != "public-key" {
			continue
		}
		id, err := decode(c.ID)
		if err != nil || len(id) == 0 {
			return request{}, errors.New("credential id is missing or not base64url")
		}
		req.allow = append(req.allow, credential{id, c.Transports})
	}
	// An empty list would let any passkey for the site answer.
	if len(pk.AllowCredentials) > 0 && len(req.allow) == 0 {
		return request{}, errors.New("no allowed credential has a supported type")
	}

	req.clientData, err = marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{"webauthn.get", encode(challenge), origin, false})
	return req, err
}

// parseOrigin returns the serialized origin of raw and its host name. It
// accepts https, and http for localhost.
func parseOrigin(raw string) (origin, host string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("origin: %w", err)
	}
	host = strings.ToLower(u.Hostname())
	if host == "" || u.User != nil || (u.Scheme != "https" && (u.Scheme != "http" || host != "localhost")) {
		return "", "", fmt.Errorf("origin %q is not an https URL", raw)
	}
	name := host
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	origin = u.Scheme + "://" + name
	if p := u.Port(); p != "" && !(u.Scheme == "https" && p == "443") && !(u.Scheme == "http" && p == "80") {
		origin += ":" + p
	}
	return origin, host, nil
}

// rpMatches reports whether rpID is host or a parent domain of it. It has no
// public suffix list, so it only refuses single-label parents.
func rpMatches(rpID, host string) bool {
	return rpID == host || strings.Contains(rpID, ".") && strings.HasSuffix(host, "."+rpID)
}

func (r result) encode(clientData []byte) ([]byte, error) {
	type response struct {
		AuthenticatorData string  `json:"authenticatorData"`
		ClientDataJSON    string  `json:"clientDataJSON"`
		Signature         string  `json:"signature"`
		UserHandle        *string `json:"userHandle"`
	}
	var user *string
	if len(r.userHandle) > 0 {
		s := encode(r.userHandle)
		user = &s
	}
	return marshal(struct {
		ID         string   `json:"id"`
		RawID      string   `json:"rawId"`
		Type       string   `json:"type"`
		Response   response `json:"response"`
		Extensions struct{} `json:"extensions"`
	}{
		ID:    encode(r.id),
		RawID: encode(r.id),
		Type:  "public-key",
		Response: response{
			AuthenticatorData: encode(r.authData),
			ClientDataJSON:    encode(clientData),
			Signature:         encode(r.signature),
			UserHandle:        user,
		},
	})
}

// marshal is json.Marshal without HTML escaping.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
