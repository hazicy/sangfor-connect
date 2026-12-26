//go:build !darwin

package underlay

func detectInterfaceDNSServers(string) []string {
	return nil
}
