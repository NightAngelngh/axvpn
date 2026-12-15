package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// A real DNS datagram goes through the same local SOCKS inlet and selected
// outbound. Failure diagnoses this UDP/DNS test, never all UDP applications.
func udpDNSVia(parent context.Context, port int, target string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, 2500*time.Millisecond)
	defer cancel()
	start := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return 0, err
	}
	greeting := make([]byte, 2)
	if _, err = io.ReadFull(c, greeting); err != nil {
		return 0, err
	}
	if greeting[0] != 5 || greeting[1] != 0 {
		return 0, errors.New("SOCKS authentication unavailable")
	}
	if _, err = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return 0, err
	}
	header := make([]byte, 4)
	if _, err = io.ReadFull(c, header); err != nil {
		return 0, err
	}
	if header[0] != 5 || header[1] != 0 {
		return 0, errors.New("SOCKS UDP associate rejected")
	}
	var relayIP net.IP
	switch header[3] {
	case 1:
		relayIP = make(net.IP, 4)
	case 4:
		relayIP = make(net.IP, 16)
	default:
		return 0, errors.New("Unsupported local UDP relay address")
	}
	if _, err = io.ReadFull(c, relayIP); err != nil {
		return 0, err
	}
	pb := make([]byte, 2)
	if _, err = io.ReadFull(c, pb); err != nil {
		return 0, err
	}
	if relayIP.IsUnspecified() {
		relayIP = net.ParseIP("127.0.0.1")
	}
	if !relayIP.IsLoopback() {
		return 0, errors.New("UDP relay must be loopback")
	}
	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: relayIP, Port: int(binary.BigEndian.Uint16(pb))})
	if err != nil {
		return 0, err
	}
	defer u.Close()
	stopUDP := context.AfterFunc(ctx, func() { u.Close() })
	defer stopUDP()
	_ = u.SetDeadline(deadline)
	id := random(2)
	query := []byte{id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return 0, err
	}
	targetPort, err := strconv.Atoi(portText)
	if err != nil || targetPort < 1 || targetPort > 65535 {
		return 0, errors.New("Invalid DNS port")
	}
	destination := net.ParseIP(host).To4()
	if destination == nil {
		return 0, errors.New("Invalid diagnostic DNS target")
	}
	packet := append([]byte{0, 0, 0, 1}, destination...)
	packet = append(packet, byte(targetPort>>8), byte(targetPort))
	packet = append(packet, query...)
	if _, err = u.Write(packet); err != nil {
		return 0, err
	}
	b := make([]byte, 4096)
	n, err := u.Read(b)
	if err != nil {
		return 0, err
	}
	b = b[:n]
	if len(b) < 10 || b[0] != 0 || b[1] != 0 || b[2] != 0 || b[3] != 1 || !net.IP(b[4:8]).Equal(destination) || binary.BigEndian.Uint16(b[8:10]) != uint16(targetPort) {
		return 0, errors.New("Unexpected SOCKS UDP reply")
	}
	b = b[10:]
	if len(b) < 12 || b[0] != id[0] || b[1] != id[1] || b[2]&0x80 == 0 || b[3]&15 != 0 || binary.BigEndian.Uint16(b[6:8]) == 0 {
		return 0, errors.New("DNS reply did not confirm the request")
	}
	return time.Since(start), nil
}

func completeUDPCheck(ctx context.Context, port int, h *Health) {
	h.UDPStatus = "dns_failed"
	h.UDPMeaning = "UDP/DNS через канал не подтвердился; это не проверка всех UDP-приложений"
	for _, target := range []string{"1.1.1.1:53", "9.9.9.9:53"} {
		if ctx.Err() != nil {
			return
		}
		duration, err := udpDNSVia(ctx, port, target)
		if err == nil {
			h.UDPStatus = "dns_pass"
			h.UDPms = duration.Milliseconds()
			h.UDPTarget = target
			h.UDPMeaning = "Получен ответ UDP/DNS через этот профиль"
			return
		}
	}
}
