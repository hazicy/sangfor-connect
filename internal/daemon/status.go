package daemon

import "errors"

var ErrStopped = errors.New("background proxy is not running")
