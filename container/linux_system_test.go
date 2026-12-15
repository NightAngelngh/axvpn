//go:build linux

package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func labModify(kind uint16, data []byte) error {
	fd, e := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if e != nil {
		return e
	}
	defer syscall.Close(fd)
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 3})
	if e = syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); e != nil {
		return e
	}
	b := make([]byte, 16+len(data))
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:], kind)
	binary.LittleEndian.PutUint16(b[6:], 5)
	binary.LittleEndian.PutUint32(b[8:], 1)
	copy(b[16:], data)
	if e = syscall.Sendto(fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); e != nil {
		return e
	}
	b = make([]byte, 8192)
	n, _, e := syscall.Recvfrom(fd, b, 0)
	if e != nil {
		return e
	}
	msgs, e := syscall.ParseNetlinkMessage(b[:n])
	if e != nil {
		return e
	}
	for _, m := range msgs {
		if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
			code := int32(binary.LittleEndian.Uint32(m.Data))
			if code == 0 {
				return nil
			}
			return syscall.Errno(-code)
		}
	}
	return errors.New("no ACK")
}
func labLink(name string, up bool, pid int) error {
	iface, e := net.InterfaceByName(name)
	if e != nil {
		return e
	}
	d := make([]byte, 16)
	binary.LittleEndian.PutUint32(d[4:], uint32(iface.Index))
	if up {
		binary.LittleEndian.PutUint32(d[8:], 1)
		binary.LittleEndian.PutUint32(d[12:], 1)
	}
	if pid > 0 {
		d = append(d, nlAttr(19, nlInt(uint32(pid)))...)
	}
	return labModify(16, d)
}
func labAddress(name, cidr string) error {
	iface, e := net.InterfaceByName(name)
	if e != nil {
		return e
	}
	ip, n, e := net.ParseCIDR(cidr)
	if e != nil {
		return e
	}
	prefix, _ := n.Mask.Size()
	d := make([]byte, 8)
	d[0] = syscall.AF_INET
	d[1] = byte(prefix)
	binary.LittleEndian.PutUint32(d[4:], uint32(iface.Index))
	d = append(d, nlAttr(1, ip.To4())...)
	d = append(d, nlAttr(2, ip.To4())...)
	return netlinkAdd(20, d)
}
func labDefault(name, gateway string) error {
	iface, e := net.InterfaceByName(name)
	if e != nil {
		return e
	}
	d := make([]byte, 12)
	d[0] = syscall.AF_INET
	d[4] = 254
	d[5] = 4
	d[7] = 1
	d = append(d, nlAttr(4, nlInt(uint32(iface.Index)))...)
	d = append(d, nlAttr(5, net.ParseIP(gateway).To4())...)
	return netlinkAdd(24, d)
}
func labPair() error {
	peer := append(make([]byte, 16), nlAttr(3, []byte("labpeer\x00"))...)
	linkinfo := append(nlAttr(1, []byte("veth\x00")), nlAttr(2|0x8000, nlAttr(1, peer))...)
	d := append(make([]byte, 16), nlAttr(3, []byte("veth0\x00"))...)
	d = append(d, nlAttr(18|0x8000, linkinfo)...)
	return netlinkAdd(16, d)
}
func TestLabClientHelper(t *testing.T) {
	if os.Getenv("AXVPN_LAB_CHILD") != "1" {
		t.Skip("isolated subprocess")
	}
	encoder := json.NewEncoder(os.Stdout)
	decoder := json.NewDecoder(os.Stdin)
	encoder.Encode(M{"ready": true})
	for {
		var command M
		if decoder.Decode(&command) != nil {
			return
		}
		result := M{}
		switch str(command, "op") {
		case "configure":
			err := labLink("lo", true, 0)
			if err == nil {
				err = labLink("labpeer", true, 0)
			}
			if err == nil {
				err = labAddress("labpeer", "172.31.255.1/30")
			}
			if err == nil {
				err = labDefault("labpeer", "172.31.255.2")
			}
			if err != nil {
				result["error"] = err.Error()
			} else {
				result["ok"] = true
			}
		case "get":
			cert, _ := os.ReadFile("/tmp/lab-ca.pem")
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(cert)
			client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}}
			response, err := client.Get("https://93.184.216.34/")
			if err != nil {
				result["error"] = err.Error()
			} else {
				body, _ := io.ReadAll(response.Body)
				response.Body.Close()
				result["body"] = string(body)
			}
		case "udp":
			u, err := net.DialTimeout("udp", "1.1.1.1:53", time.Second)
			if err == nil {
				u.SetDeadline(time.Now().Add(3 * time.Second))
				query := []byte{12, 34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
				_, err = u.Write(query)
				if err == nil {
					b := make([]byte, 512)
					n, e := u.Read(b)
					err = e
					if e == nil && n >= 12 && b[2]&128 != 0 {
						result["ok"] = true
					}
				}
				u.Close()
			}
			if err != nil {
				result["error"] = err.Error()
			}
		}
		encoder.Encode(result)
	}
}
func TestLinuxIsolatedLifecycle(t *testing.T) {
	marker, _ := os.ReadFile("/etc/axvpn-system-lab")
	cmdline, _ := os.ReadFile("/proc/cmdline")
	if os.Getenv("AXVPN_SYSTEM_LAB") != "1" || string(marker) != "qemu-isolated\n" || !strings.Contains(string(cmdline), "axvpn_lab=1") {
		t.Skip("requires isolated QEMU fixture")
	}
	if err := labLink("lo", true, 0); err != nil {
		t.Fatal(err)
	}
	executable, _ := os.Executable()
	child := exec.Command(executable, "-test.run=^TestLabClientHelper$", "-test.v=false")
	child.Env = append(os.Environ(), "AXVPN_LAB_CHILD=1")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	stdin, _ := child.StdinPipe()
	stdout, _ := child.StdoutPipe()
	child.Stderr = os.Stderr
	if e := child.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	encoder := json.NewEncoder(stdin)
	decoder := json.NewDecoder(bufio.NewReader(stdout))
	var ready M
	if decoder.Decode(&ready) != nil {
		t.Fatal("client namespace failed")
	}
	exchange := func(op string) M {
		encoder.Encode(M{"op": op})
		var result M
		if e := decoder.Decode(&result); e != nil {
			t.Fatal(e)
		}
		return result
	}
	if e := labPair(); e != nil {
		t.Fatal("veth pair", e)
	}
	if e := labLink("labpeer", false, child.Process.Pid); e != nil {
		t.Fatal("move peer", e)
	}
	if e := labLink("veth0", true, 0); e != nil {
		t.Fatal(e)
	}
	for _, cidr := range []string{"172.31.255.2/30", "192.0.2.2/32"} {
		if e := labAddress("veth0", cidr); e != nil {
			t.Fatal(e)
		}
	}
	if result := exchange("configure"); result["ok"] != true {
		t.Fatal(result)
	}
	if e := labDefault("veth0", "172.31.255.1"); e != nil {
		t.Fatal(e)
	}
	fixture := &Engine{Binary: "/bin/fixture-core", Runtime: "/run/fixture"}
	config := M{"log": M{"level": "error"}, "inbounds": []any{M{"type": "shadowsocks", "listen": "192.0.2.2", "listen_port": 10888, "method": "aes-128-gcm", "password": "lab-password"}, M{"type": "shadowsocks", "listen": "192.0.2.2", "listen_port": 10889, "method": "aes-128-gcm", "password": "lab-password"}, M{"type": "http", "listen": "127.0.0.1", "listen_port": 9999}}, "outbounds": []any{M{"type": "direct", "tag": "exit"}}, "route": M{"rules": []any{M{"network": "tcp", "action": "route", "outbound": "exit", "override_address": "127.0.0.1", "override_port": 9443}, M{"network": "udp", "action": "route", "outbound": "exit", "override_address": "127.0.0.1", "override_port": 1053}}}}
	server, err := fixture.Start(config, 9999)
	if err != nil {
		t.Fatal("fixture server", err)
	}
	defer server.Stop()
	app := exec.Command("/bin/axvpn")
	app.Env = append(os.Environ(), "AXVPN_DATA=/data", "AXVPN_RUNTIME=/run/axvpn", "AXVPN_HEALTH_PRIMARY=https://93.184.216.34/generate_204", "AXVPN_HEALTH_SECONDARY=https://93.184.216.34/generate_204", "SSL_CERT_FILE=/tmp/lab-ca.pem")
	app.Stdout = os.Stderr
	app.Stderr = os.Stderr
	if err = app.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { app.Process.Kill(); app.Wait() }()
	// CPU-only TCG can take several seconds for the password KDF.
	client := &http.Client{Timeout: 30 * time.Second}
	base := "http://127.0.0.1:7070/api/"
	cookie, csrf := "", ""
	call := func(path string, body M) (M, int) {
		var reader io.Reader
		method := "GET"
		if body != nil {
			raw, _ := json.Marshal(body)
			reader = strings.NewReader(string(raw))
			method = "POST"
		}
		r, _ := http.NewRequest(method, base+path, reader)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		response, e := client.Do(r)
		if e != nil {
			return M{"error": e.Error()}, 0
		}
		defer response.Body.Close()
		if values := response.Cookies(); len(values) > 0 {
			cookie = values[0].Name + "=" + values[0].Value
		}
		var out M
		json.NewDecoder(response.Body).Decode(&out)
		return out, response.StatusCode
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		h, code := call("healthz", nil)
		if code == 200 {
			startup := obj(h, "startup")
			if startup["phase"] == "ready" {
				break
			}
			if startup["code"] != "" && startup["code"] != nil {
				t.Fatal("startup", h)
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("panel startup deadline", h)
		}
		time.Sleep(100 * time.Millisecond)
	}
	password := "admin"
	if _, e := os.Stat("/data/lab-state-ok"); e == nil {
		password = "lab-panel-password"
	}
	auth, code := call("login", M{"password": password})
	if code != 200 {
		t.Fatal("login", code, auth)
	}
	csrf = str(auth, "csrf")
	state, code := call("state", nil)
	if code != 200 {
		t.Fatal(state)
	}
	if len(arr(state, "sources")) == 0 {
		uri := "ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:lab-password")) + "@192.0.2.2:"
		_, code = call("import", M{"name": "Persistent lab", "text": uri + "10888#One\n" + uri + "10889#Two"})
		if code != 200 {
			t.Fatal("import", code)
		}
		state, _ = call("state", nil)
	}
	sources := arr(state, "sources")
	source := sources[0].(M)
	profiles := arr(source, "profiles")
	if len(profiles) != 2 {
		t.Fatal("stored profiles", state)
	}
	ids := []string{str(profiles[0].(M), "id"), str(profiles[1].(M), "id")}
	if password != "admin" {
		if str(obj(state, "active"), "id") == "" {
			t.Fatal("saved selection lost after power off")
		}
		if result := exchange("get"); result["body"] != "lab-ok" {
			t.Fatal("persisted exit not restored", result)
		}
		t.Log("Password, subscription and running selected exit survived a complete VM power cycle")
	}
	selectID := func(id string) {
		result, code := call("select", M{"id": id})
		if code != 202 {
			t.Fatal("select", code, result)
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			state, _ = call("status", nil)
			if state["busy"] == false {
				if str(state, "lastError") != "" {
					t.Fatal("switch", state)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("switch deadline")
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	for i := 0; i < 20; i++ {
		selectID(ids[i%2])
		if i%5 == 4 {
			t.Logf("Completed %d real switches", i+1)
		}
	}
	if result := exchange("get"); result["body"] != "lab-ok" {
		t.Fatal("forwarded HTTPS", result)
	}
	if result := exchange("udp"); result["ok"] != true {
		t.Fatal("forwarded UDP", result)
	}
	t.Log("Real veth ingress -> guard -> TUN -> Shadowsocks: HTTPS and UDP passed after 20 switches")
	// Exhaust only this disposable VM disk, then require rollback without publishing
	// the new selected identity. No production filesystem is touched by this test.
	fill, err := os.OpenFile("/data/lab-fill", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 256*1024)
	for {
		if _, err = fill.Write(chunk); err != nil {
			break
		}
	}
	fill.Close()
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("disk fill", err)
	}
	result, code := call("select", M{"id": ids[0]})
	if code != 202 {
		t.Fatal("disk-full select", code, result)
	}
	fullDeadline := time.Now().Add(120 * time.Second)
	for {
		state, _ = call("status", nil)
		if state["busy"] == false {
			break
		}
		if time.Now().After(fullDeadline) {
			t.Fatal("disk-full rollback deadline")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(str(state, "lastError"), "место") || str(obj(state, "active"), "id") != ids[1] {
		t.Fatal("disk-full commit was not rejected safely", state)
	}
	if result := exchange("get"); result["body"] != "lab-ok" {
		t.Fatal("disk-full rollback did not restore old exit", result)
	}
	if err = os.Remove("/data/lab-fill"); err != nil {
		t.Fatal(err)
	}
	t.Log("Disk full: rejected save, preserved selected identity and recovered the previous real exit")
	// Force a process crash and prove the persistent kernel guard survives.
	diagnostic, _ := call("diagnostics", nil)
	pid := integer(obj(diagnostic, "process")["pid"])
	if pid <= 1 {
		t.Fatal("core PID unavailable")
	}
	syscall.Kill(pid, syscall.SIGKILL)
	time.Sleep(100 * time.Millisecond)
	if !guardReady() {
		t.Fatal("guard vanished with core")
	}
	if result := exchange("get"); result["body"] == "lab-ok" {
		t.Fatal("traffic escaped after core crash")
	}
	if _, code := call("healthz", nil); code != 200 {
		t.Fatal("panel lost with core")
	}
	selectID(ids[0])
	if result := exchange("get"); result["body"] != "lab-ok" {
		t.Fatal("recovery failed", result)
	}
	if password == "admin" {
		if _, code = call("password", M{"current": "admin", "password": "lab-panel-password"}); code != 200 {
			t.Fatal("password save")
		}
	}
	markerFile, err := os.OpenFile("/data/lab-state-ok", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	markerFile.Write([]byte("saved\n"))
	markerFile.Sync()
	markerFile.Close()
	syncParent("/data/lab-state-ok")
	t.Log("Persistent data, panel password and selected profile verified; core crash did not open direct forwarding")
}

func TestLinuxPanelFailureModes(t *testing.T) {
	marker, _ := os.ReadFile("/etc/axvpn-system-lab")
	if os.Getenv("AXVPN_SYSTEM_LAB") != "1" || string(marker) != "qemu-isolated\n" {
		t.Skip("isolated QEMU only")
	}
	for _, scenario := range []struct{ data, runtime, code string }{{"/tmp/unmounted-data", "/run/axvpn", "data_mount"}, {"/data", "/data/invalid-runtime", "runtime_mount"}} {
		t.Run(scenario.code, func(t *testing.T) {
			app := exec.Command("/bin/axvpn")
			app.Env = append(os.Environ(), "AXVPN_DATA="+scenario.data, "AXVPN_RUNTIME="+scenario.runtime)
			app.Stderr = os.Stderr
			if err := app.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { app.Process.Kill(); app.Wait() }()
			client := &http.Client{Timeout: 2 * time.Second}
			deadline := time.Now().Add(45 * time.Second)
			for time.Now().Before(deadline) {
				r, err := client.Get("http://127.0.0.1:7070/api/healthz")
				if err == nil {
					var h M
					json.NewDecoder(r.Body).Decode(&h)
					r.Body.Close()
					if str(obj(h, "startup"), "code") == scenario.code {
						t.Log("Panel remained available:", scenario.code)
						return
					}
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Fatal("panel did not report startup failure")
		})
	}
}

func TestLinuxPowerLossPersistence(t *testing.T) {
	marker, _ := os.ReadFile("/etc/axvpn-system-lab")
	if os.Getenv("AXVPN_SYSTEM_LAB") != "1" || string(marker) != "qemu-isolated\n" {
		t.Skip("isolated QEMU only")
	}
	if _, err := os.Stat("/data/lab-state-ok"); err != nil {
		t.Skip("run lifecycle first")
	}
	if err := verifyDataMount("/data"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"master.key", "state.enc"} {
		if _, err := os.Stat("/data/" + name); err != nil {
			t.Fatal(err)
		}
	}
	s, err := openStore("/data", "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Password("lab-panel-password") || len(s.State.Sources) != 1 || len(s.State.Sources[0].Profiles) != 2 || s.State.Active == nil {
		t.Fatal("committed state lost after unsynced VM power off")
	}
	t.Log("Committed encrypted state, password, subscription and choice survived poweroff -fn without global sync")
}
