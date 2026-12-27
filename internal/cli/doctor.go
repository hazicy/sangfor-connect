//go:build !tun

package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/hazicy/sangfor-connect/internal/diagnostics"
)

func doctorStopped() error {
	var s diagnostics.Snapshot
	opts, _, err := loadCommandOptions(nil, os.Environ, "start")
	cfg := opts.Config
	if err == nil && cfg.ServerAddress == "" {
		var path string
		path, err = profileFilePath()
		if err == nil {
			err = applyProfile(path, &cfg)
		}
	}
	if err == nil {
		err = validateConfig(cfg)
	}
	if err != nil {
		detail := err.Error()
		if errors.Is(err, errNoProfile) {
			detail = "尚未保存 VPN 配置，请在终端运行 sconnect 完成首次配置"
		}
		s.Add("配置", "FAIL", detail)
		s.Add("后台服务", "SKIP", "未运行")
	} else {
		s.Add("配置", "OK", fmt.Sprintf("%s · %s:%d（未验证凭据）", cfg.Protocol, cfg.ServerAddress, cfg.ServerPort))
		s.Add("后台服务", "FAIL", "未运行，请执行 sconnect start")
	}
	return s.Print(os.Stdout, "doctor")
}
