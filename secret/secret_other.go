//go:build !windows && !linux

package secret

import (
	"context"
	"errors"
)

func newSealer(context.Context, string) (sealer, error) {
	return nil, errors.New("not supported on this system")
}
