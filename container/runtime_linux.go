package main

import (
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Local admin diagnostic only; refuse to signal anything outside our PID ns.
func stopCoreProbe() M {
	b, e := os.ReadFile("/proc/1/comm")
	if e != nil || strings.TrimSpace(string(b)) != "axvpn" {
		return M{"error": "not an AxVPN PID namespace"}
	}
	dirs, _ := os.ReadDir("/proc")
	n := 0
	for _, d := range dirs {
		pid, e := strconv.Atoi(d.Name())
		if e != nil || pid <= 1 {
			continue
		}
		name, _ := os.ReadFile("/proc/" + d.Name() + "/comm")
		if strings.TrimSpace(string(name)) != "sing-box" {
			continue
		}
		stat, _ := os.ReadFile("/proc/" + d.Name() + "/stat")
		fields := strings.Fields(string(stat))
		if len(fields) < 4 || fields[3] != "1" {
			continue
		}
		p, e := os.FindProcess(pid)
		if e == nil && p.Signal(syscall.SIGTERM) == nil {
			n++
		}
	}
	return M{"stopped": n}
}

func platformTunnel() bool { return true }
func syncParent(path string) error {
	d, e := os.Open(path)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func prepareForwarding() error {
	if e := installForwardGuard(); e != nil {
		return e
	}
	iface, e := defaultVeth()
	if e != nil {
		return e
	}
	for _, name := range []string{"all", "default", iface} {
		p := "/proc/sys/net/ipv4/conf/" + name + "/rp_filter"
		b, e := os.ReadFile(p)
		if e != nil {
			return e
		}
		if strings.TrimSpace(string(b)) != "0" {
			if e = os.WriteFile(p, []byte("0\n"), 0644); e != nil {
				return e
			}
		}
	}
	p := "/proc/sys/net/ipv4/ip_forward"
	b, e := os.ReadFile(p)
	if e != nil {
		return e
	}
	if strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	return os.WriteFile(p, []byte("1\n"), 0644)
}
func platformProbe() M {
	m := M{"os": runtime.GOOS, "arch": runtime.GOARCH}
	b, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if e == nil {
		m["ipForward"] = strings.TrimSpace(string(b))
	}
	fd, e := syscall.Open("/dev/net/tun", syscall.O_RDWR, 0)
	if e != nil {
		m["tunError"] = e.Error()
		return m
	}
	defer syscall.Close(fd)
	var ifr [40]byte
	copy(ifr[:16], "axprobe")
	ifr[16] = 1
	ifr[17] = 16
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(0x400454ca), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		m["tunError"] = errno.Error()
	} else {
		m["tunCreate"] = true
	}
	return m
}

func verifyRuntime(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	var s syscall.Statfs_t
	if e := syscall.Statfs(path, &s); e != nil {
		return e
	}
	if uint64(s.Type) != 0x01021994 {
		return errors.New("AXVPN_RUNTIME должен находиться в tmpfs: смонтируйте RAM-диск в /run")
	}
	return nil
}

// TUN RX is injected by userspace toward clients (download); TX is client upload.
func trafficCounters() (uint64, uint64, bool) {
	b, e := os.ReadFile("/proc/net/dev")
	if e != nil {
		return 0, 0, false
	}
	return parseTraffic(string(b))
}
