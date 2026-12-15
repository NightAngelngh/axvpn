package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func (e *Engine) xrayPath() string {
	if e.XrayBinary != "" {
		return e.XrayBinary
	}
	suffix := ""
	if strings.HasSuffix(e.Binary, ".exe") {
		suffix = ".exe"
	}
	return filepath.Join(filepath.Dir(e.Binary), "xray"+suffix)
}
func compileXray(p *Profile, port int) M {
	plan := obj(p.Out, "config")
	config := M{"log": M{"loglevel": "error"}, "inbounds": []any{M{"tag": "client", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": M{"auth": "noauth", "udp": true, "ip": "127.0.0.1"}}}, "outbounds": plan["outbounds"]}
	if balance := obj(plan, "balance"); len(balance) > 0 {
		config["routing"] = M{"domainStrategy": "AsIs", "balancers": []any{balance}, "rules": []any{M{"type": "field", "network": "tcp,udp", "balancerTag": "selected"}}}
		config["burstObservatory"] = M{"subjectSelector": []string{"xexit-"}, "pingConfig": M{"destination": "https://www.gstatic.com/generate_204", "connectivity": "https://cp.cloudflare.com/generate_204", "interval": "60s", "sampling": 2, "timeout": "8s", "httpMethod": "GET"}}
	}
	return config
}
func (e *Engine) checkXray(p *Profile, port int) error {
	return e.checkXrayContext(context.Background(), p, port)
}
func (e *Engine) checkXrayContext(parent context.Context, p *Profile, port int) error {
	if er := validXrayWrapper(p.Out); er != nil {
		return er
	}
	f, er := e.configFile(compileXray(p, port))
	if er != nil {
		return er
	}
	defer os.Remove(f)
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, e.xrayPath(), "run", "-test", "-c", f).Run() != nil {
		return errors.New("Xray отклонил конфигурацию или отсутствует в образе")
	}
	return nil
}
func (e *Engine) validateProfile(p *Profile, port int, tunnel bool) error {
	return e.validateProfileContext(context.Background(), p, port, tunnel)
}
func (e *Engine) validateProfileContext(ctx context.Context, p *Profile, port int, tunnel bool) error {
	if p != nil && str(p.Out, "type") == "xray" {
		if er := e.checkXrayContext(ctx, p, 2090); er != nil {
			return er
		}
	}
	return e.validateContext(ctx, compileConfig(p, port, tunnel))
}
func (e *Engine) startXray(p *Profile, port int) (*Running, error) {
	return e.startXrayContext(context.Background(), p, port)
}
func (e *Engine) startXrayContext(ctx context.Context, p *Profile, port int) (*Running, error) {
	if er := e.checkXrayContext(ctx, p, port); er != nil {
		return nil, er
	}
	reservation, er := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if er != nil {
		return nil, errors.New("Локальный порт Xray уже занят")
	}
	reservation.Close()
	f, er := e.configFile(compileXray(p, port))
	if er != nil {
		return nil, er
	}
	defer os.Remove(f)
	r := &Running{done: make(chan struct{}), localPort: port}
	r.cmd = exec.Command(e.xrayPath(), "run", "-c", f)
	r.cmd.Stdout = &r.logs
	r.cmd.Stderr = &r.logs
	if r.cmd.Start() != nil {
		return nil, errors.New("Не удалось запустить Xray")
	}
	r.alive.Store(true)
	go func() { _ = r.cmd.Wait(); r.alive.Store(false); close(r.done) }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			r.Stop()
			return nil, ctx.Err()
		}
		if !r.alive.Load() {
			r.Stop()
			return nil, errors.New("Xray завершился при запуске")
		}
		c, er := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if er == nil {
			c.Close()
			if r.alive.Load() {
				return r, nil
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	r.Stop()
	return nil, errors.New("Xray не открыл локальный SOCKS-вход")
}
func (e *Engine) startProfile(p *Profile, port int, tunnel bool) (*Running, error) {
	return e.startProfileContext(context.Background(), p, port, tunnel)
}
func (e *Engine) startProfileContext(ctx context.Context, p *Profile, port int, tunnel bool) (*Running, error) {
	if p == nil || str(p.Out, "type") != "xray" {
		return e.startContext(ctx, compileConfig(p, port, tunnel), port)
	}
	xp, er := freePort()
	if er != nil {
		return nil, er
	}
	child, er := e.startXrayContext(ctx, p, xp)
	if er != nil {
		return nil, er
	}
	c := compileConfig(p, port, tunnel)
	out := arr(c, "outbounds")[0].(M)
	out["server_port"] = xp
	r, er := e.startContext(ctx, c, port)
	if er != nil {
		child.Stop()
		return nil, er
	}
	r.aux = []*Running{child}
	// If either process dies, close the other. A dead Xray must not leave a
	// seemingly healthy TUN process; ingress remains covered by the blackhole.
	go func() {
		select {
		case <-child.done:
			r.Stop()
		case <-r.done:
			child.Stop()
		}
	}()
	return r, nil
}
