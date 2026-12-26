//go:build !darwin && !linux

package hook_func

func CheckTUN() error { return nil }
