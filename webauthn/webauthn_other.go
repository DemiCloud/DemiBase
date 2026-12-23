//go:build !windows

package webauthn

import (
	"context"
	"errors"
	"fmt"
)

func available() bool { return false }

func assert(context.Context, request) (result, error) {
	return result{}, fmt.Errorf("webauthn: %w", errors.ErrUnsupported)
}
