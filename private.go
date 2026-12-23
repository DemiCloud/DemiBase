package demibase

import "errors"

// ErrNotPrivate is wrapped by CheckPrivate when other users can access a file.
var ErrNotPrivate = errors.New("accessible by other users")
