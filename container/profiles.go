package main

// Ported ideas from RouteBox subscriptions.py/proxy_protocols.py: inventory only,
// no provider routes, bounded input, per-profile rejection. No personal data copied.
import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type M = map[string]any
type Profile struct {
	Strategy       string    `json:"strategy,omitempty"`
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Aliases        []string  `json:"aliases,omitempty"`
	Protocol       string    `json:"protocol"`
	Kind           string    `json:"kind,omitempty"`
	Host           string    `json:"host"`
	Port           int       `json:"port"`
	Supported      bool      `json:"supported"`
	Reason         string    `json:"reason,omitempty"`
	Out            M         `json:"out,omitempty"`
	Health         *Health   `json:"health,omitempty"`
	Members        []Profile `json:"members,omitempty"`    // Public inventory projection only.
	Standalone     *bool     `json:"standalone,omitempty"` // nil: legacy inventory, infer once.
	StandaloneName string    `json:"standaloneName,omitempty"`
}
type Source struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	URL        string    `json:"url,omitempty"`
	Updated    string    `json:"updated"`
	Profiles   []Profile `json:"profiles"`
	Duplicates int       `json:"duplicates"`
	Remote     bool      `json:"remote"`
}

const maxImport = 2 << 20

var uuidRE = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var hostRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

func hash(b []byte) string     { s := sha256.Sum256(b); return hex.EncodeToString(s[:16]) }
func str(m M, k string) string { s, _ := m[k].(string); return s }
func obj(m M, k string) M {
	v, _ := m[k].(map[string]any)
	if v == nil {
		return M{}
	}
	return v
}
func arr(m M, k string) []any { v, _ := m[k].([]any); return v }
func integer(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		i, _ := strconv.Atoi(x)
		return i
	}
	return 0
}
func b64(s string) (string, error) {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		b, e := enc.DecodeString(s)
		if e == nil {
			return string(b), nil
		}
	}
	return "", errors.New("Некорректный Base64")
}
func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	r := []rune(s)
	if len(r) > 120 {
		r = r[:120]
	}
	if len(r) == 0 {
		return "Сервер"
	}
	return string(r)
}
func hostOK(s string) bool {
	return net.ParseIP(s) != nil || hostRE.MatchString(s) && !strings.Contains(s, "..")
}
func only(m M, keys string) error {
	set := " " + keys + " "
	for k := range m {
		if !strings.Contains(set, " "+k+" ") {
			return errors.New("Неизвестные или неподдерживаемые параметры профиля")
		}
	}
	return nil
}
func validOut(o M) error {
	typ := str(o, "type")
	if typ == "xray" {
		return validXrayWrapper(o)
	}
	base := "type tag server server_port"
	extra := ""
	switch typ {
	case "vless":
		extra = "uuid flow tls transport packet_encoding"
	case "vmess":
		extra = "uuid security alter_id tls transport"
	case "trojan":
		extra = "password tls transport"
	case "shadowsocks":
		extra = "method password udp_over_tcp"
	case "hysteria2":
		extra = "password tls obfs up_mbps down_mbps bbr_profile"
	case "tuic":
		extra = "uuid password tls congestion_control udp_relay_mode zero_rtt_handshake"
	default:
		return errors.New("Протокол не поддерживается этим импортом")
	}
	if e := only(o, base+" "+extra); e != nil {
		return e
	}
	if !hostOK(str(o, "server")) || integer(o["server_port"]) < 1 || integer(o["server_port"]) > 65535 {
		return errors.New("Некорректные адрес или порт")
	}
	if typ == "vless" || typ == "vmess" || typ == "tuic" {
		if !uuidRE.MatchString(str(o, "uuid")) {
			return errors.New("Некорректный UUID")
		}
	}
	if typ == "shadowsocks" || typ == "hysteria2" || typ == "trojan" || typ == "tuic" {
		if len(str(o, "password")) == 0 || len(str(o, "password")) > 4096 {
			return errors.New("Некорректный пароль протокола")
		}
	}
	if typ == "shadowsocks" {
		switch str(o, "method") {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		default:
			return errors.New("Метод Shadowsocks не поддерживается")
		}
	}
	t := obj(o, "tls")
	if e := only(t, "enabled server_name insecure alpn utls reality"); e != nil {
		return e
	}
	if t["insecure"] == true {
		return errors.New("Профиль отключает проверку TLS")
	}
	if t["enabled"] == true && !hostOK(str(t, "server_name")) {
		return errors.New("Некорректный SNI")
	}
	if typ == "trojan" || typ == "hysteria2" || typ == "tuic" {
		if t["enabled"] != true {
			return errors.New("Этот протокол требует TLS")
		}
	}
	if e := only(obj(t, "utls"), "enabled fingerprint"); e != nil {
		return e
	}
	r := obj(t, "reality")
	if e := only(r, "enabled public_key short_id"); e != nil {
		return e
	}
	if r["enabled"] == true {
		b, e := base64.RawURLEncoding.DecodeString(str(r, "public_key"))
		if e != nil || len(b) != 32 {
			return errors.New("Некорректный ключ REALITY")
		}
		v, e := hex.DecodeString(str(r, "short_id"))
		if e != nil || len(v) > 8 {
			return errors.New("Некорректный Short ID")
		}
	}
	tr := obj(o, "transport")
	if len(tr) > 0 {
		switch str(tr, "type") {
		case "ws":
			if e := only(tr, "type path headers max_early_data early_data_header_name"); e != nil {
				return e
			}
			if e := only(obj(tr, "headers"), "Host"); e != nil {
				return e
			}
		case "grpc":
			if e := only(tr, "type service_name"); e != nil {
				return e
			}
		case "http":
			if e := only(tr, "type host path method"); e != nil {
				return e
			}
		default:
			return errors.New("Транспорт не поддерживается (включая XHTTP)")
		}
	}
	if f := str(o, "flow"); f != "" && (f != "xtls-rprx-vision" || len(tr) > 0) {
		return errors.New("Несовместимый VLESS flow")
	}
	if e := only(obj(o, "obfs"), "type password"); e != nil {
		return e
	}
	if v := obj(o, "obfs"); len(v) > 0 && (str(v, "type") != "salamander" || str(v, "password") == "") {
		return errors.New("Неподдерживаемая маскировка")
	}
	return nil
}
func uriOut(line string) (M, string, error) {
	u, e := url.Parse(line)
	if e != nil {
		return nil, "", errors.New("Некорректная ссылка")
	}
	q := u.Query()
	name := safeName(u.Fragment)
	typ := u.Scheme
	if typ == "vmess" {
		s, e := b64(strings.TrimPrefix(strings.Split(line, "#")[0], "vmess://"))
		if e != nil {
			return nil, name, e
		}
		var v M
		if json.Unmarshal([]byte(s), &v) != nil {
			return nil, name, errors.New("Некорректный VMess JSON")
		}
		name = safeName(str(v, "ps"))
		if e := only(v, "v ps add port id aid scy net type host path tls sni alpn fp allowInsecure"); e != nil {
			return M{"type": "vmess"}, name, e
		}
		if x := fmt.Sprint(v["allowInsecure"]); x == "1" || strings.EqualFold(x, "true") {
			return M{"type": "vmess"}, name, errors.New("Профиль отключает проверку TLS")
		}
		if x := str(v, "type"); x != "" && x != "none" {
			return M{"type": "vmess"}, name, errors.New("Камуфляж VMess не поддерживается")
		}
		if x := str(v, "tls"); x != "" && x != "none" && x != "tls" {
			return M{"type": "vmess"}, name, errors.New("Защита VMess не поддерживается")
		}
		o := M{"type": "vmess", "server": v["add"], "server_port": integer(v["port"]), "uuid": v["id"], "security": "auto", "alter_id": integer(v["aid"])}
		if x := str(v, "scy"); x != "" {
			o["security"] = x
		}
		if str(v, "tls") == "tls" {
			sni := str(v, "sni")
			if sni == "" {
				sni = str(v, "add")
			}
			tls := M{"enabled": true, "server_name": sni}
			if x := str(v, "alpn"); x != "" {
				tls["alpn"] = strings.Split(x, ",")
			}
			if x := str(v, "fp"); x != "" {
				tls["utls"] = M{"enabled": true, "fingerprint": x}
			}
			o["tls"] = tls
		}
		if n := str(v, "net"); n != "" && n != "tcp" {
			if n != "ws" {
				return o, safeName(str(v, "ps")), errors.New("Транспорт VMess не поддерживается")
			}
			o["transport"] = M{"type": "ws", "path": str(v, "path"), "headers": M{"Host": str(v, "host")}}
		}
		return o, safeName(str(v, "ps")), nil
	}
	if typ == "hy2" {
		typ = "hysteria2"
	}
	if typ == "ss" {
		typ = "shadowsocks"
		if u.User == nil {
			s, e := b64(u.Host + u.Path)
			if e != nil {
				return nil, name, e
			}
			u, e = url.Parse("ss://" + s)
			if e != nil {
				return nil, name, e
			}
		}
	}
	o := M{"type": typ, "server": u.Hostname(), "server_port": 443}
	if u.Port() != "" {
		o["server_port"] = integer(u.Port())
	}
	login := ""
	if u.User != nil {
		login = u.User.Username()
		if p, yes := u.User.Password(); yes {
			login += ":" + p
		}
	}
	if typ == "vless" && q.Get("type") == "xhttp" {
		wrapped, er := xhttpURI(u)
		return wrapped, name, er
	}
	allowed := "sni serverName security type path host fp pbk sid flow alpn encryption allowInsecure insecure serviceName obfs obfs-password upmbps downmbps congestion_control udp_relay_mode"
	for k, vs := range q {
		if !strings.Contains(" "+allowed+" ", " "+k+" ") || len(vs) != 1 {
			return o, name, errors.New("Неизвестный параметр ссылки; профиль не изменён")
		}
	}
	if q.Get("allowInsecure") == "1" || q.Get("allowInsecure") == "true" || q.Get("insecure") == "1" || q.Get("insecure") == "true" {
		return o, name, errors.New("Профиль отключает проверку TLS")
	}
	switch typ {
	case "vless":
		o["uuid"] = login
		if f := q.Get("flow"); f != "" {
			o["flow"] = f
		}
		if q.Get("encryption") != "" && q.Get("encryption") != "none" {
			return o, name, errors.New("Шифрование VLESS не поддерживается")
		}
	case "trojan", "hysteria2":
		o["password"] = login
	case "tuic":
		if u.User == nil {
			return o, name, errors.New("Нет UUID")
		}
		o["uuid"] = u.User.Username()
		o["password"], _ = u.User.Password()
		for _, k := range []string{"congestion_control", "udp_relay_mode"} {
			if q.Get(k) != "" {
				o[k] = q.Get(k)
			}
		}
	case "shadowsocks":
		if !strings.Contains(login, ":") {
			login, e = b64(login)
			if e != nil {
				return o, name, e
			}
		}
		a := strings.SplitN(login, ":", 2)
		if len(a) != 2 {
			return o, name, errors.New("Некорректные данные Shadowsocks")
		}
		o["method"] = a[0]
		o["password"] = a[1]
	default:
		return o, name, errors.New("Протокол ссылки пока не поддерживается")
	}
	sec := q.Get("security")
	if typ == "hysteria2" || typ == "trojan" || typ == "tuic" {
		sec = "tls"
	}
	if sec != "" && sec != "none" {
		if sec != "tls" && sec != "reality" {
			return o, name, errors.New("Неизвестная защита")
		}
		sni := q.Get("sni")
		if sni == "" {
			sni = q.Get("serverName")
		}
		if sni == "" {
			sni = u.Hostname()
		}
		t := M{"enabled": true, "server_name": sni}
		if a := q.Get("alpn"); a != "" {
			t["alpn"] = strings.Split(a, ",")
		}
		if fp := q.Get("fp"); fp != "" {
			t["utls"] = M{"enabled": true, "fingerprint": fp}
		}
		if sec == "reality" {
			t["reality"] = M{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}
			if t["utls"] == nil {
				t["utls"] = M{"enabled": true, "fingerprint": "chrome"}
			}
		}
		o["tls"] = t
	}
	if n := q.Get("type"); n != "" && n != "tcp" && n != "raw" {
		switch n {
		case "ws":
			o["transport"] = M{"type": "ws", "path": q.Get("path"), "headers": M{"Host": q.Get("host")}}
		case "grpc":
			o["transport"] = M{"type": "grpc", "service_name": q.Get("serviceName")}
		default:
			return o, name, errors.New("Транспорт не поддерживается (XHTTP не поддерживается)")
		}
	}
	if typ == "hysteria2" {
		if q.Get("obfs") != "" {
			o["obfs"] = M{"type": q.Get("obfs"), "password": q.Get("obfs-password")}
		}
		for _, k := range []string{"upmbps", "downmbps"} {
			if q.Get(k) != "" {
				o[strings.Replace(k, "mbps", "_mbps", 1)] = integer(q.Get(k))
			}
		}
	}
	return o, name, nil
}
func xrayOut(v M) (M, error) {
	if nativeXrayNeeded(v) {
		return xraySingle(v)
	}
	if str(obj(v, "streamSettings"), "network") == "xhttp" {
		return nil, errors.New("XHTTP Xray не поддерживается текущим ядром sing-box")
	}
	if len(obj(obj(v, "streamSettings"), "finalmask")) > 0 && !xrayHysteriaBBR(v) {
		return nil, errors.New("Фрагментация/finalmask Xray не поддерживается текущим импортом")
	}
	if v["proxySettings"] != nil || v["mux"] != nil {
		return nil, errors.New("Цепочки и mux Xray не поддерживаются")
	}
	s := obj(v, "settings")
	st := obj(v, "streamSettings")
	if e := only(st, "network security tlsSettings realitySettings wsSettings grpcSettings tcpSettings rawSettings hysteriaSettings finalmask"); e != nil {
		return nil, e
	}
	typ := str(v, "protocol")
	o := M{"type": typ}
	var n, user M
	switch typ {
	case "vless", "vmess":
		ns := arr(s, "vnext")
		if len(ns) != 1 {
			return nil, errors.New("Ожидается один сервер Xray")
		}
		n, _ = ns[0].(map[string]any)
		us := arr(n, "users")
		if len(us) != 1 {
			return nil, errors.New("Ожидается один пользователь")
		}
		user, _ = us[0].(map[string]any)
		o["uuid"] = str(user, "id")
		if str(user, "encryption") != "" && str(user, "encryption") != "none" {
			return nil, errors.New("Шифрование VLESS не поддерживается")
		}
		if str(user, "flow") != "" {
			o["flow"] = str(user, "flow")
		}
		if typ == "vmess" {
			o["security"] = "auto"
			o["alter_id"] = integer(user["alterId"])
		}
	case "shadowsocks", "trojan":
		ns := arr(s, "servers")
		if len(ns) != 1 {
			return nil, errors.New("Ожидается один сервер")
		}
		n, _ = ns[0].(map[string]any)
		o["password"] = str(n, "password")
		if typ == "shadowsocks" {
			o["method"] = str(n, "method")
		}
	case "hysteria":
		if integer(s["version"]) != 2 || integer(obj(st, "hysteriaSettings")["version"]) != 2 {
			return nil, errors.New("Поддерживается Hysteria 2")
		}
		o["type"] = "hysteria2"
		n = s
		o["password"] = str(obj(st, "hysteriaSettings"), "auth")
		if len(obj(st, "finalmask")) > 0 && !xrayHysteriaBBR(v) {
			return nil, errors.New("Параметры finalmask Xray не переносятся автоматически")
		}
		if xrayHysteriaBBR(v) {
			o["bbr_profile"] = "standard"
		}
	default:
		return nil, errors.New("Протокол Xray не поддерживается")
	}
	o["server"] = str(n, "address")
	o["server_port"] = integer(n["port"])
	sec := str(st, "security")
	if sec != "" && sec != "none" {
		if sec != "tls" && sec != "reality" {
			return nil, errors.New("Защита Xray не поддерживается")
		}
		key := "tlsSettings"
		if sec == "reality" {
			key = "realitySettings"
		}
		t := obj(st, key)
		if e := only(t, "serverName fingerprint alpn allowInsecure insecure publicKey password shortId show spiderX"); e != nil {
			return nil, e
		}
		if t["allowInsecure"] == true || t["insecure"] == true {
			return nil, errors.New("Проверка TLS отключена")
		}
		sni := str(t, "serverName")
		if sni == "" {
			sni = str(o, "server")
		}
		tls := M{"enabled": true, "server_name": sni}
		if t["alpn"] != nil {
			tls["alpn"] = t["alpn"]
		}
		if str(t, "fingerprint") != "" {
			tls["utls"] = M{"enabled": true, "fingerprint": t["fingerprint"]}
		}
		if sec == "reality" {
			pk := str(t, "publicKey")
			if pk == "" {
				pk = str(t, "password")
			}
			tls["reality"] = M{"enabled": true, "public_key": pk, "short_id": str(t, "shortId")}
			if tls["utls"] == nil {
				tls["utls"] = M{"enabled": true, "fingerprint": "chrome"}
			}
		}
		o["tls"] = tls
	}
	switch str(st, "network") {
	case "", "tcp", "raw":
		if len(obj(st, "tcpSettings")) > 0 || len(obj(st, "rawSettings")) > 0 {
			return nil, errors.New("Дополнительные TCP параметры не поддерживаются")
		}
	case "ws":
		w := obj(st, "wsSettings")
		if e := only(w, "path host headers"); e != nil {
			return nil, e
		}
		h := str(w, "host")
		if h == "" {
			h = str(obj(w, "headers"), "Host")
		}
		o["transport"] = M{"type": "ws", "path": str(w, "path"), "headers": M{"Host": h}}
	case "grpc":
		o["transport"] = M{"type": "grpc", "service_name": str(obj(st, "grpcSettings"), "serviceName")}
	case "hysteria":
		if str(o, "type") != "hysteria2" {
			return nil, errors.New("Некорректный транспорт")
		}
	default:
		return nil, errors.New("Транспорт Xray не поддерживается")
	}
	return o, nil
}

// Recognize only this exact non-obfuscating QUIC congestion setting.
func xrayHysteriaBBR(v M) bool {
	if str(v, "protocol") != "hysteria" || integer(obj(v, "settings")["version"]) != 2 {
		return false
	}
	f := obj(obj(v, "streamSettings"), "finalmask")
	q := obj(f, "quicParams")
	return len(f) == 1 && len(q) == 2 && q["debug"] == false && str(q, "congestion") == "bbr"
}
func parseProfiles(raw []byte, sourceID string) ([]Profile, int, error) {
	if len(raw) > maxImport {
		return nil, 0, errors.New("Лимит подписки 2 МиБ")
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	if text == "" {
		return nil, 0, errors.New("Пустая подписка")
	}
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") && !strings.Contains(text, "://") {
		s, e := b64(strings.Join(strings.Fields(text), ""))
		if e != nil {
			return nil, 0, errors.New("Нужны ссылки, Base64 или JSON Xray/sing-box; YAML пока не поддерживается")
		}
		text = s
	}
	ps := []Profile{}
	seen := map[string]int{}
	dups := 0
	standalone := true
	add := func(o M, name string, e error, rawIdentity string, disabled bool) {
		if o != nil {
			if h := str(o, "server"); h != "" {
				o["server"] = strings.ToLower(h)
			}
			if u := str(o, "uuid"); u != "" {
				o["uuid"] = strings.ToLower(u)
			}
			tls := obj(o, "tls")
			if h := str(tls, "server_name"); h != "" {
				tls["server_name"] = strings.ToLower(h)
			}
			r := obj(tls, "reality")
			if sid := str(r, "short_id"); sid != "" {
				r["short_id"] = strings.ToLower(sid)
			}
		}
		if e == nil {
			e = validOut(o)
		}
		if disabled {
			e = errors.New("Запись отключена поставщиком")
		}
		idb, _ := json.Marshal(o)
		if e != nil {
			idb = []byte(rawIdentity)
		}
		id := hash(append([]byte(sourceID+"\x00"), idb...))
		if index, exists := seen[id]; exists {
			dups++
			alias := safeName(name)
			p := &ps[index]
			if standalone {
				v := true
				p.Standalone = &v
				p.StandaloneName = safeName(name)
			}
			if alias != p.Name && len(p.Aliases) < 32 {
				found := false
				for _, n := range p.Aliases {
					if n == alias {
						found = true
					}
				}
				if !found {
					p.Aliases = append(p.Aliases, alias)
				}
			}
			return
		}
		seen[id] = len(ps)
		p := Profile{ID: id, Name: safeName(name), Protocol: str(o, "type"), Host: str(o, "server"), Port: integer(o["server_port"]), Supported: e == nil, Out: o}
		origin := standalone
		p.Standalone = &origin
		if standalone {
			p.StandaloneName = p.Name
		}
		p.Kind = strings.ToUpper(p.Protocol)
		if p.Protocol == "xray" && e == nil {
			p.Protocol = "vless"
			p.Kind = "VLESS · Xray"
			plan := obj(o, "config")
			if len(obj(plan, "balance")) > 0 {
				p.Kind = "Автовыбор · Xray"
			} else if outs := arr(plan, "outbounds"); len(outs) > 0 {
				if first, ok := outs[0].(M); ok {
					p.Kind = "VLESS · " + strings.ToUpper(str(obj(first, "streamSettings"), "network")) + " · Xray"
				}
			}
		}
		if p.Protocol == "xray-composite" {
			p.Kind = "Составной профиль Xray"
		}
		if p.Protocol == "vless" && str(o, "type") != "xray" {
			p.Kind = "VLESS"
			if obj(o, "tls")["enabled"] == true {
				p.Kind += " TLS"
			}
			if obj(obj(o, "tls"), "reality")["enabled"] == true {
				p.Kind = "VLESS REALITY"
			}
			tr := str(obj(o, "transport"), "type")
			if tr == "" {
				tr = "TCP"
			}
			p.Kind += " · " + strings.ToUpper(tr)
		}
		if p.Protocol == "" {
			p.Protocol = "unknown"
		}
		if e != nil {
			p.Reason = e.Error()
			p.Out = nil
		}
		ps = append(ps, p)
	}
	if strings.HasPrefix(strings.TrimSpace(text), "{") || strings.HasPrefix(strings.TrimSpace(text), "[") {
		var data any
		if json.Unmarshal([]byte(text), &data) != nil {
			return nil, 0, errors.New("Некорректный JSON")
		}
		configs, ok := data.([]any)
		if !ok {
			configs = []any{data}
		}
		if len(configs) > 1000 {
			return nil, 0, errors.New("Слишком много конфигураций")
		}
		for _, c := range configs {
			v, ok := c.(map[string]any)
			if !ok {
				return nil, 0, errors.New("Ожидается объект JSON")
			}
			outs := arr(v, "outbounds")
			if outs == nil {
				return nil, 0, errors.New("Ожидается JSON с outbounds")
			}
			if len(arr(obj(v, "routing"), "balancers")) > 0 {
				if len(ps) >= 1000 {
					return nil, 0, errors.New("Лимит 1000 профилей")
				}
				wrapped, compositeError := xrayComposite(v)
				identity, _ := json.Marshal(M{"outbounds": outs, "routing": v["routing"]})
				if compositeError != nil {
					wrapped = M{"type": "xray-composite"}
				}
				add(wrapped, str(v, "remarks"), compositeError, string(identity), false)

			}
			standalone = len(arr(obj(v, "routing"), "balancers")) == 0
			for _, a := range outs {
				if len(ps) >= 1000 {
					return nil, 0, errors.New("Лимит 1000 профилей")
				}
				o, ok := a.(map[string]any)
				if !ok {
					return nil, 0, errors.New("Некорректный outbound")
				}
				typ := str(o, "type")
				if typ == "" {
					typ = str(o, "protocol")
				}
				switch typ {
				case "direct", "block", "dns", "selector", "urltest", "freedom", "blackhole", "loopback":
					continue
				}
				name := str(o, "tag")
				if n := str(v, "remarks"); n != "" {
					name = n + " · " + name
				}
				disabled := o["enabled"] == false || o["disabled"] == true
				rawB, _ := json.Marshal(o)
				var er error
				if str(o, "protocol") != "" {
					o, er = xrayOut(o)
				} else {
					o2 := M{}
					for k, v := range o {
						if k != "tag" && k != "enabled" && k != "disabled" {
							o2[k] = v
						}
					}
					o = o2
				}
				add(o, name, er, string(rawB), disabled)
			}
			standalone = true
		}
	} else {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if len(line) > 16384 || len(ps) >= 1000 {
				return nil, 0, errors.New("Лимит 1000 профилей / 16 КиБ на ссылку")
			}
			o, name, e := uriOut(line)
			add(o, name, e, line, false)
		}
	}
	if len(ps) == 0 {
		return nil, 0, fmt.Errorf("В подписке нет профилей")
	}
	return ps, dups, nil
}
