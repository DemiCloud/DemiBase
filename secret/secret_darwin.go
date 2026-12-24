package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
	"unicode"
)

// The key is kept and read by Apple's security tool, so the keychain item trusts
// that tool and not the calling program: an updated or unsigned program reads it
// without a prompt. Any program of the same user can do the same, as with DPAPI.
const (
	securityTool = "/usr/bin/security"
	account      = "demibase-secret-key"
	exitNotFound = 44 // errSecItemNotFound
)

func newSealer(ctx context.Context, appID string) (sealer, error) {
	key, err := loadKey(ctx, appID, "")
	if err != nil {
		return nil, err
	}
	return newGCM(key, appID)
}

// loadKey returns appID's key from keychain, or from the default keychain if it
// is empty, creating the key on first use.
func loadKey(ctx context.Context, appID, keychain string) ([]byte, error) {
	// A line break would start another command in "security -i".
	if len(appID) > 256 || strings.ContainsFunc(appID, unicode.IsControl) {
		return nil, errors.New("appID is too long or has control characters")
	}
	if key, err := findKey(ctx, appID, keychain); key != nil || err != nil {
		return key, err
	}

	fresh := make([]byte, keySize)
	rand.Read(fresh)
	// The command goes to stdin, which keeps the key out of the process list.
	command := "add-generic-password -a " + account + " -s " + quote(appID) +
		" -l " + quote(appID+" encryption key") + " -w " + hex.EncodeToString(fresh)
	if keychain != "" {
		command += " " + quote(keychain)
	}
	// Without -U the first of several racing processes wins, and all of them
	// read its key. "security -i" does not report failure reliably, so the read
	// is what decides.
	_, complaint, addErr := security(ctx, command+"\n", "-i")
	key, err := findKey(ctx, appID, keychain)
	if key == nil && err == nil {
		err = errors.Join(fmt.Errorf("keychain did not keep the key: %s", complaint), addErr)
	}
	return key, err
}

// findKey returns appID's key, or nil if there is none.
func findKey(ctx context.Context, appID, keychain string) ([]byte, error) {
	args := []string{"find-generic-password", "-a", account, "-s", appID, "-w"}
	if keychain != "" {
		args = append(args, keychain)
	}
	out, complaint, err := security(ctx, "", args...)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == exitNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("keychain: %w: %s", err, complaint)
	}
	key, err := hex.DecodeString(strings.TrimSpace(out))
	if err != nil || len(key) != keySize {
		return nil, fmt.Errorf("stored key is not %d bytes of hex", keySize)
	}
	return key, nil
}

func security(ctx context.Context, stdin string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.CommandContext(ctx, securityTool, args...)
	var out, complaint bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &out, &complaint
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	return out.String(), strings.TrimSpace(complaint.String()), err
}

// quote makes s one word of a "security -i" command line.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
