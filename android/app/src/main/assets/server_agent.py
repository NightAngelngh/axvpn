#!/usr/bin/env python3
"""Privileged, bounded profile broker. Only an AF_UNIX socket; no shell input."""
import base64, copy, hashlib, hmac, ipaddress, json, os, pathlib, re, secrets, shlex, signal, socket, socketserver, sqlite3, struct, subprocess, threading, time, urllib.parse
ROOT=pathlib.Path('/opt/axvpn-server');SECRET=ROOT/'secrets';SOCKET='/run/axvpn-server/control.sock';MARK='AxVPN Android v1'
class Error(Exception):pass
def run(argv,data=None):
    p=subprocess.run(argv,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    if p.returncode:raise Error('Служба не применила изменения')
    return p.stdout.decode().strip()
def atomic(path,text,mode=0o600):
    path=pathlib.Path(path);tmp=path.with_name(path.name+'.new');fd=os.open(tmp,os.O_CREAT|os.O_TRUNC|os.O_WRONLY,mode)
    with os.fdopen(fd,'w',encoding='utf8') as f:f.write(text);f.flush();os.fsync(f.fileno())
    os.chmod(tmp,mode);os.replace(tmp,path)
def ppp_quote(value):return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'
def ident(kind,item):
    value=item if kind=='vless' else item.get('clientPublicKey',item.get('privateKey',''))+item['address'] if kind=='wireguard' else item['user']
    return kind+'-'+hashlib.sha256(value.encode()).hexdigest()[:24]
def wg_text(model,config):
    out=['[Interface]','Address = '+config['wgGateway']+'/24','ListenPort = '+str(config['wgPort']),'PrivateKey = '+config['wgPrivateKey']]
    for p in model['wireguard']:out+=['','[Peer]','PublicKey = '+p['clientPublicKey'],'PresharedKey = '+p['presharedKey'],'AllowedIPs = '+str(ipaddress.ip_interface(p['address']).ip)+'/32']
    return '\n'.join(out)+'\n'
def chap_text(old,model):
    begin='# BEGIN '+MARK;end='# END '+MARK
    if begin not in old or end not in old:raise Error('Управляемый блок PPP не найден; чужой файл не изменён')
    before,rest=old.split(begin,1);_,after=rest.split(end,1)
    lines=[ppp_quote(p['user'])+' axvpn-l2tp '+ppp_quote(p['password'])+' *' for p in model['l2tp']]
    return before+begin+'\n'+'\n'.join(lines)+'\n'+end+after
class Agent:
    def __init__(self,root=ROOT):
        self.root=root;self.secret=root/'secrets';self.lock=threading.RLock();self.sessions={};self.attempts={}
        self.db=sqlite3.connect(self.secret/'control.db',check_same_thread=False,isolation_level=None);os.chmod(self.secret/'control.db',0o600);self.db.execute('PRAGMA synchronous=FULL');self.db.execute('CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT NOT NULL)');self.db.execute('CREATE TABLE IF NOT EXISTS ppp(user TEXT,iface TEXT,pid INTEGER,PRIMARY KEY(user,iface,pid))')
        if self.get('profiles') is None:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                self.put('profiles',json.loads((self.secret/'profiles.json').read_text()));self.put('auth',json.loads((self.secret/'panel.json').read_text()));self.put('config',json.loads((self.secret/'agent.json').read_text()));self.db.execute('COMMIT')
            except Exception:self.db.execute('ROLLBACK');raise
        # SQLite is authoritative. Reconcile disk/runtime after an interrupted
        # transaction before exposing the frontend; private exports are mirrors.
        self.apply_files(self.get('profiles'),boot=True);self.mirror()
    def get(self,key):
        row=self.db.execute('SELECT v FROM kv WHERE k=?',(key,)).fetchone();return json.loads(row[0]) if row else None
    def put(self,key,value):self.db.execute('INSERT OR REPLACE INTO kv VALUES(?,?)',(key,json.dumps(value,ensure_ascii=False)))
    def mirror(self):atomic(self.secret/'profiles.json',json.dumps(self.get('profiles'),ensure_ascii=False))
    def apply_files(self,model,boot=False):
        config=self.get('config')
        if 'wireguard' in model['services']:
            content=wg_text(model,config);atomic('/etc/wireguard/axvpnwg.conf',content)
            if pathlib.Path('/sys/class/net/axvpnwg').exists():
                stripped=run(['wg-quick','strip','/etc/wireguard/axvpnwg.conf']);runtime=self.secret/'wg-runtime.conf';atomic(runtime,stripped+'\n')
                try:run(['wg','syncconf','axvpnwg',str(runtime)])
                finally:runtime.unlink(missing_ok=True)
        if 'l2tp' in model['services']:
            path=pathlib.Path('/etc/ppp/chap-secrets');old=path.read_text();atomic(path,chap_text(old,model))
    def authenticate(self,password):
        a=self.get('auth');salt=base64.b64decode(a['salt']);got=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,210000)
        return hmac.compare_digest(got,base64.b64decode(a['hash']))
    def metadata(self,model):
        result=[]
        for kind in ('vless','wireguard','l2tp'):
            for n,item in enumerate(model[kind]):
                name=urllib.parse.unquote(urllib.parse.urlsplit(item).fragment) if kind=='vless' else item.get('name',kind+' '+str(n+1))
                result.append({'id':ident(kind,item),'type':kind,'name':name,'address':item.get('address','') if isinstance(item,dict) else ''})
        return result
    def find(self,model,value):
        for kind in ('vless','wireguard','l2tp'):
            for index,item in enumerate(model[kind]):
                if hmac.compare_digest(ident(kind,item),value):return kind,index,item
        raise Error('Профиль не найден')
    def native_register(self,data,uid):
        if uid!=0:raise Error('Недостаточно прав')
        name=data.get('user','');iface=data.get('iface','');pid=int(data.get('pid',0))
        if not re.fullmatch(r'ppp[0-9]{1,5}',iface) or not 1<pid<2**31:raise Error('Некорректная PPP сессия')
        if data['op']=='ppp_down':self.db.execute('DELETE FROM ppp WHERE user=? AND iface=?',(name,iface));return {'ok':True}
        if pathlib.Path('/proc/'+str(pid)+'/comm').read_text().strip()!='pppd':raise Error('Не PPP процесс')
        if not any(p['user']==name for p in self.get('profiles')['l2tp']):raise Error('Неуправляемая учётная запись')
        self.db.execute('INSERT OR REPLACE INTO ppp VALUES(?,?,?)',(name,iface,pid));return {'ok':True}
    def revoke(self,user):
        rows=self.db.execute('SELECT iface,pid FROM ppp WHERE user=?',(user,)).fetchall()
        if rows:
            for iface,pid in rows:
                try:
                    if pathlib.Path('/proc/'+str(pid)+'/comm').read_text().strip()=='pppd' and pathlib.Path('/run/'+iface+'.pid').read_text().strip()==str(pid) and pathlib.Path('/sys/class/net/'+iface).exists():os.kill(pid,signal.SIGTERM)
                except (FileNotFoundError,ProcessLookupError):pass
            self.db.execute('DELETE FROM ppp WHERE user=?',(user,));return ''
        return 'Новые входы запрещены. Если профиль был подключён до установки учёта сессий, отключите его клиент вручную.'
    def create(self,model,data):
        kind=data.get('type');name=data.get('name','')
        if not isinstance(name,str) or len(name)>80 or any(ord(c)<32 for c in name):raise Error('Некорректное название')
        name=name.strip()
        if kind not in ('wireguard','l2tp') or kind not in model['services']:raise Error('Сначала установите эту службу в Android мастере')
        if len(model[kind])>=100:raise Error('Лимит100 профилей этого типа')
        config=self.get('config')
        if kind=='wireguard':
            pool=ipaddress.ip_network(config['wgSubnet']);used={str(ipaddress.ip_interface(p['address']).ip) for p in model[kind]};address=next((str(pool.network_address+i) for i in range(2,255) if str(pool.network_address+i) not in used),None)
            if address is None:raise Error('Подсеть WireGuard заполнена')
            private=run(['wg','genkey']);public=run(['wg','pubkey'],(private+'\n').encode());psk=run(['wg','genpsk'])
            item={'name':name or 'WireGuard '+str(len(model[kind])+1),'host':model['host'],'port':config['wgPort'],'privateKey':private,'publicKey':config['wgPublicKey'],'clientPublicKey':public,'presharedKey':psk,'address':address+'/32','gateway':config['wgGateway']}
        else:
            user=data.get('user') or 'axvpn-'+secrets.token_hex(5);password=data.get('password') or secrets.token_urlsafe(24)
            if not isinstance(user,str) or not re.fullmatch(r'[A-Za-z0-9_-]{3,64}',user):raise Error('Логин:3–64 латинских буквы/цифры/_/-')
            if not isinstance(password,str) or not 12<=len(password)<=128 or any(ord(c)<32 for c in password):raise Error('Пароль:12–128 символов без переводов строк')
            if any(p['user']==user for p in model[kind]):raise Error('Логин уже существует')
            contents=pathlib.Path('/etc/ppp/chap-secrets').read_text();before,rest=contents.split('# BEGIN '+MARK,1);_,after=rest.split('# END '+MARK,1);outside=before+after
            for line in outside.splitlines():
                try:parts=shlex.split(line,comments=True)
                except ValueError:parts=[]
                if parts and parts[0]==user:raise Error('Логин занят другой PPP настройкой')
            item={'name':name or 'L2TP '+str(len(model[kind])+1),'host':model['host'],'user':user,'password':password,'gateway':config['l2tpGateway'],'security':'none'}
        model[kind].append(item);return kind,item
    def dispatch(self,data,uid):
        with self.lock:
            now=time.time();self.sessions={k:v for k,v in self.sessions.items() if v['until']>now}
            op=data.get('op','')
            if op in ('ppp_up','ppp_down'):return self.native_register(data,uid)
            if op=='login':
                ip=str(data.get('ip',''))[:64];bucket=int(now//60);self.attempts={k:v for k,v in self.attempts.items() if v[0]==bucket}
                total=sum(v[1] for v in self.attempts.values());prev=self.attempts.get(ip,(bucket,0))[1]
                if total>=16 or prev>=6:raise Error('Много попыток. Подождите минуту')
                self.attempts[ip]=(bucket,prev+1);password=data.get('password','')
                if not isinstance(password,str) or len(password)>256 or not self.authenticate(password):raise Error('Неверный пароль')
                if len(self.sessions)>=32:self.sessions.clear()
                token=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32);self.sessions[token]={'csrf':csrf,'until':now+8*3600};return {'ok':True,'token':token,'csrf':csrf}
            token=data.get('session','');session=self.sessions.get(token)
            if not session:raise Error('Войдите в панель')
            if op!='state' and not hmac.compare_digest(str(data.get('csrf','')),session['csrf']):raise Error('Обновите страницу: CSRF проверка не пройдена')
            model=self.get('profiles')
            if op=='state':
                status={}
                for kind,unit in [('vless','axvpn-xray'),('wireguard','wg-quick@axvpnwg'),('l2tp','axvpn-l2tp')]:
                    if kind in model['services']:status[kind]=subprocess.run(['systemctl','is-active',unit],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5).stdout.decode().strip()
                return {'ok':True,'csrf':session['csrf'],'services':model['services'],'profiles':self.metadata(model),'status':status,'host':model['host'],'l2tpSecurity':'none'}
            if op=='logout':self.sessions.pop(token,None);return {'ok':True}
            if op=='config':
                kind,_,item=self.find(model,str(data.get('id','')))
                if kind=='wireguard':body='[Interface]\nPrivateKey = '+item['privateKey']+'\nAddress = '+item['address']+'\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = '+item['publicKey']+'\nPresharedKey = '+item['presharedKey']+'\nAllowedIPs = 0.0.0.0/0\nEndpoint = '+model['host']+':'+str(item['port'])+'\nPersistentKeepalive = 25\n'
                elif kind=='l2tp':body='L2TP без IPsec (без шифрования)\nСервер: '+item['host']+'\nЛогин: '+item['user']+'\nПароль: '+item['password']+'\nIPsec: выключен\n'
                else:body=item
                return {'ok':True,'text':body,'type':kind}
            if op=='password':
                old=data.get('current','');new=data.get('password','')
                if not isinstance(old,str) or not isinstance(new,str) or not 12<=len(new)<=128 or not self.authenticate(old):raise Error('Проверьте текущий пароль; новый должен иметь12–128 символов')
                salt=secrets.token_bytes(16);auth={'salt':base64.b64encode(salt).decode(),'hash':base64.b64encode(hashlib.pbkdf2_hmac('sha256',new.encode(),salt,210000)).decode()};model['panel']['password']=new
                self.db.execute('BEGIN IMMEDIATE')
                try:self.put('profiles',model);self.put('auth',auth);self.db.execute('COMMIT')
                except Exception:self.db.execute('ROLLBACK');raise Error('Пароль не сохранён')
                self.sessions={token:session}
                try:self.mirror()
                except Exception:return {'ok':True,'warning':'Пароль сохранён; резервный JSON экспорт не обновлён'}
                return {'ok':True}
            if op not in ('create','delete'):raise Error('Неизвестное действие')
            previous=copy.deepcopy(model);revoked=None;created=None
            if op=='create':kind,created=self.create(model,data)
            else:
                kind,index,item=self.find(model,str(data.get('id','')))
                if kind=='vless':raise Error('VLESS профили этой версии создаются в Android мастере')
                if kind=='l2tp':revoked=item['user']
                model[kind].pop(index)
            self.db.execute('BEGIN IMMEDIATE')
            try:self.apply_files(model);self.put('profiles',model);self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                try:self.apply_files(previous)
                except Exception:raise Error('Не удалось восстановить службу. Профили в БД сохранены, проверьте VPS через SSH')
                raise Error('Изменения отменены; предыдущая конфигурация восстановлена')
            warning=''
            try:self.mirror()
            except Exception:warning='База сохранена; резервный JSON экспорт не обновлён'
            if revoked:warning=self.revoke(revoked) or warning
            return {'ok':True,'warning':warning,'id':ident(kind,created) if created else None}
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            import pwd
            self.connection.settimeout(5);_,uid,_=struct.unpack('3i',self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if uid not in (0,pwd.getpwnam('axvpn-panel').pw_uid):return
            raw=self.rfile.readline(32769)
            if len(raw)>32768 or not raw.endswith(b'\n'):return
            data=json.loads(raw);result=self.server.agent.dispatch(data,uid)
        except Error as e:result={'ok':False,'error':str(e)}
        except Exception:result={'ok':False,'error':'Не удалось выполнить операцию; проверьте состояние VPS'}
        self.wfile.write(json.dumps(result,ensure_ascii=False).encode()+b'\n')
def main():
    pathlib.Path(SOCKET).unlink(missing_ok=True);agent=Agent()
    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads=True;request_queue_size=8
        slots=threading.BoundedSemaphore(8)
        def process_request(self,request,address):
            if not self.slots.acquire(False):request.close();return
            try:super().process_request(request,address)
            except Exception:self.slots.release();raise
        def process_request_thread(self,request,address):
            try:super().process_request_thread(request,address)
            finally:self.slots.release()
    server=Server(SOCKET,Handler);server.agent=agent;os.chmod(SOCKET,0o660);server.serve_forever()
if __name__=='__main__':main()
