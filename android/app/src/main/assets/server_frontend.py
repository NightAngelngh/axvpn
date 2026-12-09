#!/usr/bin/env python3
"""Unprivileged HTTPS frontend. Root operations go through a bounded Unix broker."""
import http.cookies, http.server, json, os, pathlib, socket, ssl, threading
ROOT=pathlib.Path('/opt/axvpn-server')
LIMIT=32768
def rpc(data):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(30);s.connect('/run/axvpn-server/control.sock');s.sendall(json.dumps(data).encode()+b'\n')
        with s.makefile('rb') as f:raw=f.readline(262145)
        if len(raw)>262144:raise ValueError()
        return json.loads(raw)
class Handler(http.server.BaseHTTPRequestHandler):
    server_version='AxVPN';sys_version='';protocol_version='HTTP/1.0'
    def log_message(self,*args):pass
    def setup(self):
        self.request.settimeout(10);super().setup()
    def send(self,code,body,kind='application/json; charset=utf-8',cookie=None):
        if isinstance(body,dict):body=json.dumps(body,ensure_ascii=False).encode()
        self.send_response(code);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)))
        for k,v in {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"}.items():self.send_header(k,v)
        if cookie:self.send_header('Set-Cookie',cookie)
        self.end_headers();self.wfile.write(body)
    def do_GET(self):
        files={'/':('server.html','text/html; charset=utf-8'),'/server.js':('server.js','text/javascript; charset=utf-8'),'/server.css':('server.css','text/css; charset=utf-8')}
        if self.path in files:
            name,kind=files[self.path];return self.send(200,(ROOT/'web'/name).read_bytes(),kind)
        if self.path=='/api/state':return self.api('state',{})
        self.send(404,{'error':'Не найдено'})
    def do_POST(self):
        allowed={'login','logout','create','config','delete','password'};op=self.path.removeprefix('/api/')
        try:
            if self.path!='/api/'+op or op not in allowed:raise ValueError()
            # Host/Origin binding also rejects DNS rebinding and cross-site form posts.
            host=self.headers.get('Host','');origin=self.headers.get('Origin','')
            if not host or origin!='https://'+host or self.headers.get('Content-Type','').split(';')[0]!='application/json':raise ValueError()
            if self.headers.get('Transfer-Encoding'):raise ValueError()
            n=int(self.headers.get('Content-Length','-1'))
            if not 0<=n<=LIMIT:raise ValueError()
            data=json.loads(self.rfile.read(n))
            if not isinstance(data,dict):raise ValueError()
        except Exception:return self.send(400,{'error':'Некорректный запрос'})
        self.api(op,data)
    def api(self,op,data):
        try:
            cookie=http.cookies.SimpleCookie();cookie.load(self.headers.get('Cookie',''))
            data.update(op=op,session=cookie['axvpn_server'].value if 'axvpn_server' in cookie else '',csrf=self.headers.get('X-CSRF-Token',''),ip=self.client_address[0])
            result=rpc(data);token=result.pop('token',None);setcookie=None
            if token:setcookie='axvpn_server='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict'
            if op=='logout':setcookie='axvpn_server=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict'
            self.send(200 if result.get('ok') else 400,result,cookie=setcookie)
        except Exception:self.send(503,{'ok':False,'error':'Служба управления недоступна'})
class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True;request_queue_size=16
    def __init__(self,*args):self.slots=threading.BoundedSemaphore(16);super().__init__(*args)
    def process_request(self,request,address):
        if not self.slots.acquire(False):request.close();return
        try:super().process_request(request,address)
        except Exception:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
    def get_request(self):
        sock,addr=self.socket.accept();sock.settimeout(10)
        return self.context.wrap_socket(sock,server_side=True,do_handshake_on_connect=False),addr
if __name__=='__main__':
    credentials=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY']);context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(credentials/'tls.crt',credentials/'tls.key')
    config=json.loads((ROOT/'panel-public.json').read_text());server=Server(('0.0.0.0' if config['public'] else '127.0.0.1',7070),Handler);server.context=context;server.serve_forever()
