package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

func nativeXrayNeeded(v M) bool {
	st := obj(v, "streamSettings")
	return str(v, "protocol") == "vless" && (str(st, "network") == "xhttp" || len(obj(st, "finalmask")) > 0 || len(obj(v, "mux")) > 0)
}

// Whitelist connection parameters only. Never retain provider inbounds, DNS,
// geo/file rules, sockopt, scripts, remote config loaders or certificate paths.
func nativeXrayOutbound(v M, tag string) (M, error) {
	bad := errors.New("Неподдерживаемые или небезопасные параметры Xray")
	if e := only(v, "tag protocol settings streamSettings mux enabled disabled"); e != nil {
		return nil, bad
	}
	if str(v, "protocol") != "vless" {
		return nil, errors.New("Для Xray-адаптера поддерживается VLESS")
	}
	s := obj(v, "settings")
	if only(s, "vnext") != nil {
		return nil, bad
	}
	ns := arr(s, "vnext")
	if len(ns) != 1 {
		return nil, bad
	}
	n, ok := ns[0].(map[string]any)
	if !ok || only(n, "address port users") != nil {
		return nil, bad
	}
	us := arr(n, "users")
	if len(us) != 1 {
		return nil, bad
	}
	u, ok := us[0].(map[string]any)
	if !ok || only(u, "id encryption flow level") != nil || !uuidRE.MatchString(str(u, "id")) || !hostOK(str(n, "address")) || integer(n["port"]) < 1 || integer(n["port"]) > 65535 {
		return nil, bad
	}
	if x := str(u, "encryption"); x != "" && x != "none" {
		return nil, errors.New("Шифрование VLESS этого профиля не поддерживается")
	}
	if integer(u["level"]) != 0 {
		return nil, bad
	}
	st := obj(v, "streamSettings")
	if only(st, "network security tlsSettings realitySettings wsSettings xhttpSettings tcpSettings rawSettings finalmask") != nil {
		return nil, bad
	}
	network := str(st, "network")
	switch network {
	case "", "tcp", "raw", "ws", "xhttp":
	default:
		return nil, bad
	}
	if len(obj(st, "tcpSettings")) > 0 || len(obj(st, "rawSettings")) > 0 {
		return nil, bad
	}
	if flow := str(u, "flow"); flow != "" && (flow != "xtls-rprx-vision" || network == "xhttp" || network == "ws") {
		return nil, bad
	}
	sec := str(st, "security")
	switch sec {
	case "", "none", "tls", "reality":
	default:
		return nil, bad
	}
	if sec == "tls" || sec == "reality" {
		key := "tlsSettings"
		if sec == "reality" {
			key = "realitySettings"
		}
		t := obj(st, key)
		if only(t, "serverName fingerprint alpn allowInsecure insecure publicKey password shortId spiderX show verifyPeerCertByName") != nil || t["allowInsecure"] == true || t["insecure"] == true {
			return nil, bad
		}
		if !hostOK(str(t, "serverName")) {
			return nil, bad
		}
		if verified := str(t, "verifyPeerCertByName"); verified != "" {
			for _, name := range strings.Split(verified, ",") {
				if !hostOK(strings.TrimSpace(name)) {
					return nil, bad
				}
			}
		}
		if sec == "reality" {
			pk := str(t, "publicKey")
			if pk == "" {
				pk = str(t, "password")
			}
			decoded, e := b64(pk)
			if e != nil || len(decoded) != 32 {
				return nil, bad
			}
			if !regexp.MustCompile(`^[0-9a-fA-F]{0,16}$`).MatchString(str(t, "shortId")) || len(str(t, "shortId"))%2 != 0 {
				return nil, bad
			}
		}
	}
	if network == "ws" && only(obj(st, "wsSettings"), "path host headers") != nil {
		return nil, bad
	}
	if network == "xhttp" {
		if e := safeXHTTP(obj(st, "xhttpSettings"), 0); e != nil {
			return nil, e
		}
	}
	if f := obj(st, "finalmask"); len(f) > 0 {
		if only(f, "tcp") != nil || len(arr(f, "tcp")) == 0 || len(arr(f, "tcp")) > 4 {
			return nil, bad
		}
		for _, raw := range arr(f, "tcp") {
			m, ok := raw.(map[string]any)
			if !ok || only(m, "type settings") != nil || str(m, "type") != "fragment" || only(obj(m, "settings"), "packets length delay lengths delays maxSplit") != nil {
				return nil, bad
			}
		}
	}
	if m := obj(v, "mux"); len(m) > 0 {
		if only(m, "enabled concurrency xudpConcurrency xudpProxyUDP443") != nil {
			return nil, bad
		}
		for _, k := range []string{"concurrency", "xudpConcurrency"} {
			if integer(m[k]) < -1 || integer(m[k]) > 64 {
				return nil, bad
			}
		}
		if x := str(m, "xudpProxyUDP443"); x != "" && x != "allow" && x != "skip" && x != "reject" {
			return nil, bad
		}
	}
	if !safeXrayValues(v, 0) {
		return nil, bad
	}
	b, _ := json.Marshal(v)
	if len(b) > 65536 {
		return nil, bad
	}
	var out M
	json.Unmarshal(b, &out)
	delete(out, "enabled")
	delete(out, "disabled")
	out["tag"] = tag
	obj(out, "settings")["vnext"].([]any)[0].(map[string]any)["address"] = strings.ToLower(str(n, "address"))
	return out, nil
}

func safeXHTTP(x M, depth int) error {
	bad := errors.New("Неизвестные параметры XHTTP; профиль оставлен без изменения")
	if depth > 1 || only(x, "host path mode headers xPaddingBytes xPaddingObfsMode xPaddingKey xPaddingHeader xPaddingPlacement xPaddingMethod uplinkHTTPMethod sessionIDPlacement sessionIDKey sessionIDTable sessionIDLength seqPlacement seqKey uplinkDataPlacement uplinkDataKey uplinkChunkSize noGRPCHeader noSSEHeader scMaxEachPostBytes scMinPostsIntervalMs scMaxBufferedPosts scStreamUpServerSecs serverMaxHeaderBytes xmux extra") != nil {
		return bad
	}
	if mode := str(x, "mode"); mode != "" && mode != "auto" && mode != "packet-up" && mode != "stream-up" && mode != "stream-one" {
		return bad
	}
	if only(obj(x, "xmux"), "maxConcurrency maxConnections cMaxReuseTimes hMaxRequestTimes hMaxReusableSecs hKeepAlivePeriod") != nil {
		return bad
	}
	if extra := obj(x, "extra"); len(extra) > 0 {
		return safeXHTTP(extra, depth+1)
	}
	return nil
}

func safeXrayValues(v any, depth int) bool {
	if depth > 14 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		if len(x) > 64 {
			return false
		}
		for k, v := range x {
			if len(k) > 100 || !safeXrayValues(v, depth+1) {
				return false
			}
		}
	case []any:
		if len(x) > 64 {
			return false
		}
		for _, v := range x {
			if !safeXrayValues(v, depth+1) {
				return false
			}
		}
	case string:
		if len(x) > 4096 || strings.ContainsAny(x, "\r\n\x00") {
			return false
		}
	case float64:
		if x < -1 || x > 32<<20 {
			return false
		}
	case int:
		if x < -1 || x > 32<<20 {
			return false
		}
	case bool, nil:
	default:
		return false
	}
	return true
}

func wrapXray(outs []any, balance M) M {
	first := outs[0].(M)
	server := arr(obj(first, "settings"), "vnext")[0].(M)
	plan := M{"outbounds": outs}
	if len(balance) > 0 {
		plan["balance"] = balance
	}
	return M{"type": "xray", "server": str(server, "address"), "server_port": integer(server["port"]), "config": plan}
}

func xraySingle(v M) (M, error) {
	out, e := nativeXrayOutbound(v, "xexit-0")
	if e != nil {
		return nil, e
	}
	return wrapXray([]any{out}, nil), nil
}

func xrayComposite(v M) (M, error) {
	bad := errors.New("Составной профиль Xray имеет неподдерживаемые параметры")
	bs := arr(obj(v, "routing"), "balancers")
	if len(bs) != 1 {
		return nil, bad
	}
	b, ok := bs[0].(M)
	if !ok || only(b, "tag selector strategy fallbackTag") != nil {
		return nil, bad
	}
	selectors := arr(b, "selector")
	if len(selectors) == 0 || len(selectors) > 32 {
		return nil, bad
	}
	outs := []any{}
	names := map[string]string{}
	orderedNames := []string{}
	for _, entry := range arr(v, "outbounds") {
		o, ok := entry.(M)
		if !ok {
			return nil, bad
		}
		tag := str(o, "tag")
		selected := false
		for _, s := range selectors {
			p, ok := s.(string)
			if !ok || p == "" {
				return nil, bad
			}
			if strings.HasPrefix(tag, p) {
				selected = true
			}
		}
		if !selected {
			continue
		}
		if len(outs) >= 32 {
			return nil, bad
		}
		if o["enabled"] == false || o["disabled"] == true {
			return nil, errors.New("Составной профиль содержит отключённый сервер")
		}
		next := fmt.Sprintf("xexit-%d", len(outs))
		clean, e := nativeXrayOutbound(o, next)
		if e != nil {
			return nil, e
		}
		outs = append(outs, clean)
		names[tag] = next
		orderedNames = append(orderedNames, tag)
	}
	if len(outs) == 0 {
		return nil, bad
	}
	strategy := obj(b, "strategy")
	if only(strategy, "type settings") != nil {
		return nil, bad
	}
	typ := strings.ToLower(str(strategy, "type"))
	switch typ {
	case "leastload", "leastping", "random", "roundrobin":
	default:
		return nil, bad
	}
	settings := obj(strategy, "settings")
	if only(settings, "maxRTT expected baselines tolerance costs") != nil {
		return nil, bad
	}
	if integer(settings["expected"]) < 0 || integer(settings["expected"]) > 32 {
		return nil, bad
	}
	for _, d := range append([]any{settings["maxRTT"]}, arr(settings, "baselines")...) {
		if d == nil {
			continue
		}
		s, ok := d.(string)
		if !ok {
			return nil, bad
		}
		t, e := time.ParseDuration(s)
		if e != nil || t < 0 || t > 30*time.Second {
			return nil, bad
		}
	}
	if !safeXrayValues(settings, 0) {
		return nil, bad
	}
	copyB, _ := json.Marshal(settings)
	cleanSettings := M{}
	json.Unmarshal(copyB, &cleanSettings)
	costs := []any{}
	for _, r := range arr(settings, "costs") {
		c, ok := r.(M)
		if !ok || only(c, "regexp match value") != nil {
			return nil, bad
		}
		match := str(c, "match")
		if len(match) > 256 {
			return nil, bad
		}
		for _, old := range orderedNames {
			next := names[old]
			hit := strings.Contains(old, match)
			if c["regexp"] == true {
				rx, e := regexp.Compile(match)
				if e != nil {
					return nil, bad
				}
				hit = rx.MatchString(old)
			}
			if hit {
				costs = append(costs, M{"match": next, "value": c["value"]})
			}
		}
	}
	cleanSettings["costs"] = costs
	balance := M{"tag": "selected", "selector": []string{"xexit-"}, "strategy": M{"type": typ, "settings": cleanSettings}}
	fallback := names[str(b, "fallbackTag")]
	if str(b, "fallbackTag") != "" && fallback == "" {
		return nil, bad
	}
	if fallback != "" {
		balance["fallbackTag"] = fallback
	}
	return wrapXray(outs, balance), nil
}

func validXrayWrapper(o M) error {
	if only(o, "type server server_port config") != nil || !hostOK(str(o, "server")) || integer(o["server_port"]) < 1 || integer(o["server_port"]) > 65535 {
		return errors.New("Некорректный Xray профиль")
	}
	plan := obj(o, "config")
	if only(plan, "outbounds balance") != nil || len(arr(plan, "outbounds")) == 0 || len(arr(plan, "outbounds")) > 32 {
		return errors.New("Некорректный Xray план")
	}
	known := map[string]bool{}
	for i, v := range arr(plan, "outbounds") {
		m, ok := v.(M)
		if !ok {
			return errors.New("Некорректный Xray outbound")
		}
		if _, e := nativeXrayOutbound(m, str(m, "tag")); e != nil {
			return e
		}
		if str(m, "tag") != fmt.Sprintf("xexit-%d", i) {
			return errors.New("Некорректный tag Xray")
		}
		known[str(m, "tag")] = true
	}
	if b, exists := plan["balance"]; exists {
		balance, ok := b.(M)
		if !ok || only(balance, "tag selector strategy fallbackTag") != nil || str(balance, "tag") != "selected" {
			return errors.New("Некорректный балансировщик Xray")
		}
		selectors, er := json.Marshal(balance["selector"])
		if er != nil || string(selectors) != `["xexit-"]` {
			return errors.New("Некорректный selector Xray")
		}
		if f := str(balance, "fallbackTag"); f != "" && !known[f] {
			return errors.New("Некорректный fallback Xray")
		}
		s := obj(balance, "strategy")
		if only(s, "type settings") != nil {
			return errors.New("Некорректная стратегия Xray")
		}
		switch str(s, "type") {
		case "leastload", "leastping", "random", "roundrobin":
		default:
			return errors.New("Неизвестная стратегия Xray")
		}
		settings := obj(s, "settings")
		if only(settings, "maxRTT expected baselines tolerance costs") != nil || !safeXrayValues(settings, 0) {
			return errors.New("Некорректные параметры стратегии Xray")
		}
		for _, v := range arr(settings, "costs") {
			c, ok := v.(M)
			if !ok || only(c, "match value") != nil || !known[str(c, "match")] {
				return errors.New("Некорректный вес Xray")
			}
		}
	}
	return nil
}

func xhttpURI(u *url.URL) (M, error) {
	q := u.Query()
	allowed := "sni serverName security type path host mode fp pbk sid flow encryption alpn extra"
	for k, vs := range q {
		if !strings.Contains(" "+allowed+" ", " "+k+" ") || len(vs) != 1 {
			return nil, errors.New("Неизвестный параметр XHTTP ссылки")
		}
	}
	if u.User == nil {
		return nil, errors.New("Нет UUID")
	}
	port := 443
	if u.Port() != "" {
		port = integer(u.Port())
	}
	x := M{"path": q.Get("path"), "host": q.Get("host"), "mode": q.Get("mode")}
	if raw := q.Get("extra"); raw != "" {
		var extra M
		if json.Unmarshal([]byte(raw), &extra) != nil {
			return nil, errors.New("Некорректный XHTTP extra")
		}
		x["extra"] = extra
	}
	sec := q.Get("security")
	st := M{"network": "xhttp", "security": sec, "xhttpSettings": x}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("serverName")
	}
	if sni == "" {
		sni = u.Hostname()
	}
	t := M{"serverName": sni}
	if fp := q.Get("fp"); fp != "" {
		t["fingerprint"] = fp
	}
	if alpn := q.Get("alpn"); alpn != "" {
		t["alpn"] = strings.Split(alpn, ",")
	}
	if sec == "reality" {
		t["publicKey"] = q.Get("pbk")
		t["shortId"] = q.Get("sid")
		st["realitySettings"] = t
	} else if sec == "tls" {
		st["tlsSettings"] = t
	}
	user := M{"id": u.User.Username(), "encryption": "none"}
	if enc := q.Get("encryption"); enc != "" {
		user["encryption"] = enc
	}
	if flow := q.Get("flow"); flow != "" {
		user["flow"] = flow
	}
	return xraySingle(M{"protocol": "vless", "settings": M{"vnext": []any{M{"address": u.Hostname(), "port": port, "users": []any{user}}}}, "streamSettings": st})
}
