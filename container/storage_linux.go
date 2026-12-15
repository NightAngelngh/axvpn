package main

import (
	"errors"
	"os"
)

func verifyDataMount(path string) error {
	if os.Getenv("AXVPN_ALLOW_ROOT_DATA") == "1" {
		return nil
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return errors.New("Не удалось проверить постоянный mount /data")
	}
	return validateDataMount(path, string(b))
}
func quarantineForwarding() error {
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("0\n"), 0644)
}
