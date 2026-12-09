// Local contract fixture; never connects to a router or executes supplied commands.
package main

import (
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "net/http"
 "strings"
 "sync"
 "sync/atomic"

 "golang.org/x/crypto/ssh"
)
var auth atomic.Int64
var writes atomic.Int64
var mu sync.Mutex
var sources=[]map[string]any{}
var selected string
func main(){
 key,_:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);signer,_:=ssh.NewSignerFromKey(key)
 config:=&ssh.ServerConfig{PasswordCallback:func(c ssh.ConnMetadata,p []byte)(*ssh.Permissions,error){auth.Add(1);if c.User()!="admin"||string(p)!="test-only"{return nil,fmt.Errorf("denied")};return nil,nil}}
 config.AddHostKey(signer)
 http.HandleFunc("/stats",func(w http.ResponseWriter,r *http.Request){json.NewEncoder(w).Encode(map[string]any{"auth":auth.Load(),"writes":writes.Load()})})
 http.HandleFunc("/api/",panel)
 go http.ListenAndServe("127.0.0.1:2223",nil)
 listener,e:=net.Listen("tcp","127.0.0.1:2222");if e!=nil{panic(e)}
 fmt.Println("Local SSH/RouterOS/panel fixture ready on 127.0.0.1:2222; stats on2223")
 for{c,e:=listener.Accept();if e!=nil{return};go func(){defer c.Close();_,channels,requests,e:=ssh.NewServerConn(c,config);if e!=nil{return};go ssh.DiscardRequests(requests);for incoming:=range channels{switch incoming.ChannelType(){case "session":ch,req,e:=incoming.Accept();if e!=nil{continue};go func(){defer ch.Close();for r:=range req{if r.Type!="exec"{r.Reply(false,nil);continue};var v struct{Command string};ssh.Unmarshal(r.Payload,&v);r.Reply(true,nil);response,code:=router(v.Command);io.WriteString(ch,response);ch.SendRequest("exit-status",false,ssh.Marshal(struct{Code uint32}{code}));return}}();case "direct-tcpip":var v struct{Host string;Port uint32;Origin string;OriginPort uint32};ssh.Unmarshal(incoming.ExtraData(),&v);if v.Host!="127.0.0.1"||v.Port!=7070{incoming.Reject(ssh.Prohibited,"fixture only");continue};target,e:=net.Dial("tcp","127.0.0.1:2223");if e!=nil{continue};ch,req,e:=incoming.Accept();if e!=nil{target.Close();continue};go ssh.DiscardRequests(req);go func(){defer ch.Close();defer target.Close();go io.Copy(ch,target);io.Copy(target,ch)}();default:incoming.Reject(ssh.UnknownChannelType,"fixture")}}}()}
}
func router(command string)(string,uint32){
 if strings.Contains(command,"/system/resource/get version"){return "7.22.3 (stable)\n__AXVPN_OK__\n",0}
 if !strings.Contains(command,"/print as-value"){writes.Add(1);return "__AXVPN_ERROR__\n",0}
 var value any=[]any{}
 switch{case strings.Contains(command,"/system/resource/"):value=[]any{map[string]any{"board-name":"hAP ax2 fixture","version":"7.22.3 (stable)","architecture-name":"arm64","free-hdd-space":96<<20,"free-memory":600<<20,"total-memory":1024<<20}}
 case strings.Contains(command,"/system/package/"):value=[]any{map[string]any{"name":"container","version":"7.22.3","disabled":false}}
 case strings.Contains(command,"/system/device-mode/"):value=[]any{map[string]any{"container":true,"fetch":true,"flagged":false}}
 case strings.Contains(command,"/ip/address/"):value=[]any{map[string]any{"address":"127.0.0.1/8","interface":"br-lan","disabled":false},map[string]any{"address":"10.0.2.2/24","interface":"br-lan","disabled":false}}
 case strings.Contains(command,"/ip/route/"):value=[]any{map[string]any{"dst-address":"0.0.0.0/0","gateway":"192.0.2.1","routing-table":"main","disabled":false}}
 case strings.Contains(command,"/interface/list/"):value=[]any{map[string]any{"name":"WAN"}}
 case strings.Contains(command,"/interface/"):value=[]any{map[string]any{"name":"br-lan","type":"bridge","disabled":false}}
 case strings.Contains(command,"/ipv6/settings/"):value=[]any{map[string]any{"disable-ipv6":true}}
 }
 b,_:=json.Marshal(value);return string(b)+"\n__AXVPN_OK__\n",0
}
func panel(w http.ResponseWriter,r *http.Request){mu.Lock();defer mu.Unlock();w.Header().Set("Content-Type","application/json");path:=strings.TrimPrefix(r.URL.Path,"/api/");var in map[string]any;if r.Body!=nil{json.NewDecoder(r.Body).Decode(&in)}
 if path=="login"{if in["password"]!="test-panel"{w.WriteHeader(401);io.WriteString(w,`{"error":"login"}`);return};w.Header().Set("Set-Cookie","axvpn=fixture; HttpOnly; SameSite=Strict");io.WriteString(w,`{"csrf":"csrf-fixture"}`);return}
 c,e:=r.Cookie("axvpn");if e!=nil||c.Value!="fixture"{w.WriteHeader(401);io.WriteString(w,`{"error":"cookie"}`);return}
 if r.Method=="POST"&&r.Header.Get("X-CSRF-Token")!="csrf-fixture"{w.WriteHeader(403);io.WriteString(w,`{"error":"csrf"}`);return}
 switch path{case "state":var active any;actual:="direct";if selected!=""{active=map[string]any{"id":selected,"name":"Fixture VPN"};actual="vpn"};json.NewEncoder(w).Encode(map[string]any{"sources":sources,"active":active,"csrf":"csrf-fixture","busy":false,"running":true,"tunnel":true,"actualExit":actual,"channel":map[string]any{"state":"healthy"},"lastError":""})
 case "import":sources=append(sources,map[string]any{"id":fmt.Sprint("source-",len(sources)+1),"name":in["name"],"profiles":[]any{map[string]any{"id":fmt.Sprint("profile-",len(sources)+1),"name":"Fixture VPN","supported":true,"protocol":"vless"}}});io.WriteString(w,`{"ok":true}`)
 case "select":selected,_=in["id"].(string);w.WriteHeader(202);io.WriteString(w,`{"ok":true}`)
 default:io.WriteString(w,`{"ok":true}`)}
}
