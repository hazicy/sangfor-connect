package daemon

import "errors"

var ErrStopped = errors.New("后台代理未运行")
