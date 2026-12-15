package main

// RouterOS may use local/main/default priorities 1/2/3 rather than Linux's
// 0/32766/32767. Preserve local delivery at priority 0; route only veth ingress
// at priority 1 to the fixed TUN table, whose high-metric blackhole survives
// core restarts. Locally created proxy sockets keep the ordinary WAN route.
import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
)

func nlAttr(kind uint16, value []byte) []byte {
	n := 4 + len(value)
	b := make([]byte, (n+3)&^3)
	binary.LittleEndian.PutUint16(b, uint16(n))
	binary.LittleEndian.PutUint16(b[2:], kind)
	copy(b[4:], value)
	return b
}
func nlInt(n uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, n); return b }
func netlinkAdd(kind uint16, data []byte) error {
	fd, e := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if e != nil {
		return e
	}
	defer syscall.Close(fd)
	if e = syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); e != nil {
		return e
	}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 3})
	b := make([]byte, 16+len(data))
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:], kind)
	binary.LittleEndian.PutUint16(b[6:], 1|4|512|1024)
	binary.LittleEndian.PutUint32(b[8:], 1)
	copy(b[16:], data)
	if e = syscall.Sendto(fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); e != nil {
		return e
	}
	buf := make([]byte, 8192)
	n, _, e := syscall.Recvfrom(fd, buf, 0)
	if e != nil {
		return e
	}
	messages, e := syscall.ParseNetlinkMessage(buf[:n])
	if e != nil {
		return e
	}
	for _, m := range messages {
		if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
			v := int32(binary.LittleEndian.Uint32(m.Data))
			if v == 0 || v == -int32(syscall.EEXIST) {
				return nil
			}
			return syscall.Errno(-v)
		}
	}
	return errors.New("no netlink acknowledgement")
}
func defaultVeth() (string, error) {
	b, e := os.ReadFile("/proc/net/route")
	if e != nil {
		return "", e
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 3 && f[1] == "00000000" && f[0] != "lo" {
			return f[0], nil
		}
	}
	return "", errors.New("no default veth route")
}
func installForwardGuard() error {
	iface, e := defaultVeth()
	if e != nil {
		return e
	}
	if len(iface) > 15 || strings.ContainsAny(iface, " \t\x00") {
		return errors.New("invalid interface")
	}
	route := make([]byte, 12)
	route[0] = syscall.AF_INET
	route[5] = 4
	route[7] = 6 // RTPROT_STATIC, RTN_BLACKHOLE
	route = append(route, nlAttr(15, nlInt(2022))...)
	route = append(route, nlAttr(6, nlInt(0x7f000000))...)
	if e = netlinkAdd(24, route); e != nil {
		return fmt.Errorf("guard route: %w", e)
	}
	local := make([]byte, 12)
	local[0] = syscall.AF_INET
	local[4] = 255
	local[7] = 1
	local = append(local, nlAttr(6, nlInt(0))...)
	local = append(local, nlAttr(15, nlInt(255))...)
	if e = netlinkAdd(32, local); e != nil {
		return fmt.Errorf("local rule: %w", e)
	}
	rule := make([]byte, 12)
	rule[0] = syscall.AF_INET
	rule[7] = 1 // FR_ACT_TO_TBL
	rule = append(rule, nlAttr(3, append([]byte(iface), 0))...)
	rule = append(rule, nlAttr(6, nlInt(1))...)
	rule = append(rule, nlAttr(15, nlInt(2022))...)
	if e = netlinkAdd(32, rule); e != nil {
		return e
	}
	if !guardReady() {
		return errors.New("guard verification failed")
	}
	return nil
}

// Verify the actual kernel objects, rather than trusting an EEXIST ACK. A
// competing early lookup must never send forwarded client packets via main.
func guardReady() bool {
	data, err := syscall.NetlinkRIB(34, syscall.AF_INET)
	if err != nil {
		return false
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return false
	}
	guardIface := ""
	conflicts := []string{}
	for _, m := range messages {
		if m.Header.Type != 32 || len(m.Data) < 12 {
			continue
		}
		table, priority := uint32(m.Data[4]), uint32(0)
		iif := ""
		attributes := m.Data[12:]
		for len(attributes) >= 4 {
			size := int(binary.LittleEndian.Uint16(attributes))
			kind := binary.LittleEndian.Uint16(attributes[2:])
			if size < 4 || size > len(attributes) {
				return false
			}
			value := attributes[4:size]
			switch kind {
			case 3:
				iif = strings.TrimRight(string(value), "\x00")
			case 6:
				if len(value) >= 4 {
					priority = binary.LittleEndian.Uint32(value)
				}
			case 15:
				if len(value) >= 4 {
					table = binary.LittleEndian.Uint32(value)
				}
			}
			next := (size + 3) &^ 3
			if next > len(attributes) {
				break
			}
			attributes = attributes[next:]
		}
		if priority == 1 && table == 2022 && iif != "" && m.Data[7] == 1 {
			guardIface = iif
		}
		if priority <= 1 && table != 255 && table != 2022 {
			conflicts = append(conflicts, iif)
		}
	}
	if guardIface == "" || guardIface == "axvpn0" {
		return false
	}
	if _, err = net.InterfaceByName(guardIface); err != nil {
		return false
	}
	for _, iif := range conflicts {
		if iif == "" || iif == guardIface {
			return false
		}
	}
	data, err = syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET)
	if err != nil {
		return false
	}
	messages, err = syscall.ParseNetlinkMessage(data)
	if err != nil {
		return false
	}
	for _, m := range messages {
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < 12 || m.Data[1] != 0 || m.Data[7] != 6 {
			continue
		}
		table := uint32(m.Data[4])
		attributes, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		for _, a := range attributes {
			if a.Attr.Type == 15 && len(a.Value) >= 4 {
				table = binary.LittleEndian.Uint32(a.Value)
			}
		}
		if table == 2022 {
			return true
		}
	}
	return false
}

func tunnelReady() bool {
	iface, e := net.InterfaceByName("axvpn0")
	if e != nil || iface.Flags&net.FlagUp == 0 {
		return false
	}
	b, e := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET)
	if e != nil {
		return false
	}
	msgs, e := syscall.ParseNetlinkMessage(b)
	if e != nil {
		return false
	}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < 12 || m.Data[1] != 0 || m.Data[7] != 1 {
			continue
		}
		table := uint32(m.Data[4])
		oif := uint32(0)
		attrs, e := syscall.ParseNetlinkRouteAttr(&m)
		if e != nil {
			continue
		}
		for _, a := range attrs {
			if len(a.Value) < 4 {
				continue
			}
			if a.Attr.Type == 15 {
				table = binary.LittleEndian.Uint32(a.Value)
			}
			if a.Attr.Type == 4 {
				oif = binary.LittleEndian.Uint32(a.Value)
			}
		}
		if table == 2022 && oif == uint32(iface.Index) {
			return true
		}
	}
	return false
}
