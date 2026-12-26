package hook_func

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRestoreDNSAfterPartialSetup(t *testing.T) {
	settings := map[string]string{"Wi-Fi": "192.0.2.1 2001:db8::1", "LAN": "There aren't any DNS Servers set on LAN.", "Manual": "192.0.2.2"}
	failure := errors.New("service unavailable")
	run := func(args ...string) (string, error) {
		switch args[0] {
		case "-listallnetworkservices":
			return "header\nWi-Fi\nLAN\n*Disabled\nManual\nBroken", nil
		case "-getdnsservers":
			if args[1] == "Broken" {
				return "", failure
			}
			return settings[args[1]], nil
		case "-setdnsservers":
			settings[args[1]] = strings.Join(args[2:], " ")
			return "", nil
		}
		t.Fatalf("unexpected command %v", args)
		return "", nil
	}
	var restores []TerminalFunc
	err := configureDNS(run, func(_ string, f TerminalFunc) { restores = append(restores, f) })
	if !errors.Is(err, failure) || len(restores) != 3 {
		t.Fatalf("setup error %v, restores %d", err, len(restores))
	}
	for name, v := range settings {
		if v != "127.0.0.1" {
			t.Fatalf("%s: %s", name, v)
		}
	}
	settings["Manual"] = "192.0.2.3"
	for _, restore := range restores {
		if err := restore(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if settings["Wi-Fi"] != "192.0.2.1 2001:db8::1" || settings["LAN"] != "Empty" || settings["Manual"] != "192.0.2.3" {
		t.Fatal(settings)
	}
}
