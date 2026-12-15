package main

import (
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func inspectProcess(pid int) M {
	m := M{"pid": pid}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 {
			switch f[0] {
			case "VmRSS:":
				n, _ := strconv.ParseUint(f[1], 10, 64)
				m["rssBytes"] = n * 1024
			case "Threads:":
				n, _ := strconv.Atoi(f[1])
				m["threads"] = n
			}
		}
	}
	if fds, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd"); err == nil {
		m["openFiles"] = len(fds)
	}
	return m
}

func systemResources(data string) M {
	m := M{}
	var fs syscall.Statfs_t
	if syscall.Statfs(data, &fs) == nil {
		m["dataAvailableBytes"] = uint64(fs.Bavail) * uint64(fs.Bsize)
		m["dataTotalBytes"] = uint64(fs.Blocks) * uint64(fs.Bsize)
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 && f[0] == "MemAvailable:" {
				n, _ := strconv.ParseUint(f[1], 10, 64)
				m["kernelAvailableRAMBytes"] = n * 1024
			}
		}
	}
	for _, name := range []string{"memory.current", "memory.max", "memory.high"} {
		if b, err := os.ReadFile("/sys/fs/cgroup/" + name); err == nil {
			value := strings.TrimSpace(string(b))
			if value == "max" {
				m[name] = value
			} else if n, err := strconv.ParseUint(value, 10, 64); err == nil {
				m[name] = n
			}
		}
	}
	if iface, err := net.InterfaceByName("axvpn0"); err == nil {
		m["tunMTU"] = iface.MTU
	}
	return m
}
