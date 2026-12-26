//go:build !darwin && !linux

package hook

func CheckTUN() error { return nil }
