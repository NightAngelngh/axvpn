#!/usr/bin/env python3
"""AxVPN Android managed VPS installer. No downloaded shell scripts, no secrets in logs.
Ubuntu 22.04/24.04 and Debian 12/13, systemd, root; Xray is supplied and SHA256-pinned.
The JSON result is secret: return only over the SSH channel into Android Keystore.
"""
import argparse, base64, hashlib, ipaddress, json, os, pathlib, re, secrets, shutil, signal, socket, subprocess, sys, time, uuid

ROOT=pathlib.Path('/opt/axvpn-server')
MARK='AxVPN Android v1'
class SetupError(Exception): pass
def run(args, data=None, timeout=120, check=True):
    p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if check and p.returncode: raise SetupError('Не выполнен шаг: '+pathlib.Path(args[0]).name)
    return p
def text(args,**kw): return run(args,**kw).stdout.decode('utf-8','replace').strip()
def active(name): return run(['systemctl','is-active','--quiet',name],check=False).returncode==0
def write(path,data,mode=0o600):
    path=pathlib.Path(path);path.parent.mkdir(parents=True,exist_ok=True);tmp=path.with_name(path.name+'.new')
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,mode)
    with os.fdopen(fd,'wb') as f: f.write(data.encode() if isinstance(data,str) else data);f.flush();os.fsync(f.fileno())
    os.chmod(tmp,mode);os.replace(tmp,path)
def request(path):
    v=json.loads(pathlib.Path(path).read_text());host=str(ipaddress.IPv4Address(v['host']))
    if not ipaddress.ip_address(host).is_global: raise SetupError('VPS должен иметь публичный IPv4')
    target=v.get('sni','www.cloudflare.com')
    if not re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?',target) or '.' not in target: raise SetupError('Неверное имя TLS цели')
    count=int(v.get('count',3));port=int(v.get('port',443));wgport=int(v.get('wgPort',51820))
    if not 1<=count<=10 or not 1<=wgport<=65535 or not 1<=port<=65535: raise SetupError('Неверный порт/число профилей')
    if v.get('vless',True) and port==7070:raise SetupError('TCP7070 зарезервирован для серверной панели')
    for k in ('vless','wireguard','l2tp','publicPanel'):
        if k in v and not isinstance(v[k],bool):raise SetupError('Неверный тип опции сервера')
    wg=ipaddress.IPv4Network(v.get('wgSubnet','10.77.0.0/24'));lp=ipaddress.IPv4Network(v.get('l2tpSubnet','10.78.0.0/24'))
    for n in (wg,lp):
        if n.prefixlen!=24 or not any(n.subnet_of(ipaddress.ip_network(s)) for s in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):raise SetupError('VPN подсети должны быть разными частными /24')
    if wg.overlaps(lp):raise SetupError('VPN подсети пересекаются')
    if v.get('wireguard') and v.get('l2tp') and wgport==1701:raise SetupError('Порт WireGuard конфликтует с L2TP')
    return {**v,'host':host,'sni':target.lower(),'count':count,'port':port,'wgPort':wgport,'wgSubnet':str(wg),'l2tpSubnet':str(lp),'vless':bool(v.get('vless',True)),'wireguard':bool(v.get('wireguard',False)),'l2tp':bool(v.get('l2tp',False))}

def load_profiles():
    if (ROOT/'secrets/control.db').exists():
        import sqlite3
        with sqlite3.connect('file:'+str(ROOT/'secrets/control.db')+'?mode=ro',uri=True) as db:
            row=db.execute("SELECT v FROM kv WHERE k='profiles'").fetchone()
            if row:return json.loads(row[0])
    return json.loads((ROOT/'secrets/profiles.json').read_text())

def distro():
    data={}
    for line in pathlib.Path('/etc/os-release').read_text().splitlines():
        if '=' in line: k,v=line.split('=',1);data[k]=v.strip('"')
    if (data.get('ID'),data.get('VERSION_ID')) not in {('ubuntu','22.04'),('ubuntu','24.04'),('debian','12'),('debian','13')}: raise SetupError('Поддерживаются Debian12/13 и Ubuntu22.04/24.04')
    if not pathlib.Path('/run/systemd/system').exists(): raise SetupError('Нужен systemd VPS, не ограниченный контейнер')
    arch=text(['uname','-m']);return data,{'x86_64':'amd64','aarch64':'arm64'}.get(arch,'')
def preflight(v):
    d,arch=distro()
    if not arch: raise SetupError('Поддерживаются amd64 и arm64 VPS')
    if ROOT.exists() and not (ROOT/'managed.json').exists(): raise SetupError('/opt/axvpn-server уже существует без метки мастера')
    if (ROOT/'managed.json').exists():
        meta=json.loads((ROOT/'managed.json').read_text())
        if meta.get('owner')!=MARK: raise SetupError('Каталог занят другой установкой')
        profiles=load_profiles()
        return {'existing':True,'arch':arch,'os':d['PRETTY_NAME'],'services':meta.get('services',[]),'profileCounts':{k:len(profiles.get(k,[])) for k in ('vless','wireguard','l2tp')},'configuration':meta.get('configuration',{})}
    for name in ('axvpn-firewall','axvpn-xray','axvpn-l2tp','axvpn-control','axvpn-panel'):
        if pathlib.Path('/etc/systemd/system/'+name+'.service').exists() or active(name):raise SetupError('Имя службы '+name+' уже занято')
    if text(['getent','passwd','axvpn-panel'],check=False):raise SetupError('Системный пользователь axvpn-panel уже существует')
    for folder in ('ip-up.d','ip-down.d'):
        if pathlib.Path('/etc/ppp',folder,'axvpn-session').exists():raise SetupError('PPP hook AxVPN уже существует')
    listeners=text(['ss','-H','-lntup'])
    ports=[('tcp',7070)]
    if v['vless']: ports.append(('tcp',v['port']))
    if v['wireguard']: ports.append(('udp',v['wgPort']))
    if v['l2tp']: ports.append(('udp',1701))
    for proto,port in ports:
        for line in listeners.splitlines():
            words=line.split()
            if words and words[0].startswith(proto) and len(words)>4 and re.search(r':'+str(port)+r'$',words[4]): raise SetupError('Порт '+str(port)+'/'+proto+' занят. Выберите другой порт или отключите эту опцию')
    if active('firewalld'): raise SetupError('Обнаружен firewalld: автоматическое изменение firewall отключено')
    if shutil.which('iptables'):
        chains=text(['iptables','-S'])+'\n'+text(['iptables','-t','nat','-S'])
        if re.search(r'\bAXVPN_(IN|FWD|NAT)\b',chains): raise SetupError('Firewall цепочки AxVPN уже заняты без метки установки')
    if v['wireguard'] and pathlib.Path('/etc/wireguard/axvpnwg.conf').exists(): raise SetupError('axvpnwg.conf уже существует')
    if v['wireguard'] and text(['ip','-o','link','show','dev','axvpnwg'],check=False):raise SetupError('Интерфейс axvpnwg уже существует')
    if v['wireguard'] or v['l2tp']:
        routes=json.loads(text(['ip','-j','route','show']))
        for pool,enabled in [(v.get('wgSubnet','10.77.0.0/24'),v['wireguard']),(v.get('l2tpSubnet','10.78.0.0/24'),v['l2tp'])]:
            if enabled:
                for route in routes:
                    dst=route.get('dst','default')
                    if dst!='default' and ipaddress.ip_network(pool).overlaps(ipaddress.ip_network(dst)):raise SetupError('VPN подсеть пересекает маршрут VPS: выберите другую /24')
    if v['l2tp']:
        for name in ('xl2tpd',):
            if active(name): raise SetupError('Уже работает L2TP: '+name+'. Служба не будет перезаписана')
        if text(['systemctl','is-enabled','xl2tpd'],check=False) in ('enabled','enabled-runtime'):raise SetupError('Стандартный xl2tpd включён на загрузке. Автоматическая установка не изменяет чужую службу')
    packages=['ca-certificates','openssl','python3','iproute2','iptables']
    if v['wireguard']: packages+=['wireguard-tools']
    if v['l2tp']: packages+=['xl2tpd','ppp','kmod']
    return {'existing':False,'arch':arch,'os':d['PRETTY_NAME'],'packages':packages,'ports':[str(n)+'/'+p for p,n in ports],'services':[k for k in ('vless','wireguard','l2tp') if v[k]],'notes':'Только свои службы и firewall цепочки; IPv4 forwarding; NAT для VPN подсетей. Существующие SSH/WAN правила не удаляются. Внешний firewall провайдера VPS надо проверить отдельно.'}
def reality_config(v,private,ids,sids):
    return {'log':{'loglevel':'none'},'inbounds':[{'tag':'reality','listen':'0.0.0.0','port':v['port'],'protocol':'vless','settings':{'clients':[{'id':i,'flow':'xtls-rprx-vision','email':'profile-'+str(n+1)} for n,i in enumerate(ids)],'decryption':'none'},'streamSettings':{'network':'tcp','security':'reality','realitySettings':{'show':False,'target':v['sni']+':443','xver':0,'serverNames':[v['sni']],'privateKey':private,'shortIds':sids}}}], 'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'blocked','protocol':'blackhole'}],'routing':{'domainStrategy':'IPOnDemand','rules':[{'type':'field','ip':['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/4','240.0.0.0/4','::1/128','fc00::/7','fe80::/10'],'outboundTag':'blocked'}]}}
def links(v,public,ids,sids):
    return ['vless://'+uid+'@'+v['host']+':'+str(v['port'])+'?encryption=none&security=reality&sni='+v['sni']+'&fp=chrome&pbk='+public+'&sid='+sid+'&type=tcp&flow=xtls-rprx-vision#VPS-'+str(n+1) for n,(uid,sid) in enumerate(zip(ids,sids))]
def tls_target(v):
    answers=socket.getaddrinfo(v['sni'],443,type=socket.SOCK_STREAM)
    if not answers or any(not ipaddress.ip_address(a[4][0]).is_global for a in answers): raise SetupError('TLS цель имеет непубличный IP')
    try:p=run(['openssl','s_client','-connect',v['sni']+':443','-servername',v['sni'],'-tls1_3','-alpn','h2','-verify_hostname',v['sni'],'-verify_return_error'],data=b'',timeout=20)
    except Exception:raise SetupError('TLS цель не проверена: проверьте DNS, время VPS и доступность TLS1.3/HTTP2')
    if b'ALPN protocol: h2' not in p.stdout: raise SetupError('TLS цель не подтвердила TLS1.3 и HTTP/2; выберите другую')
def append_owned(path,block):
    p=pathlib.Path(path);old=p.read_text() if p.exists() else ''
    if '# BEGIN '+MARK in old: raise SetupError('Метка уже существует в '+path)
    write(p,old+'\n# BEGIN '+MARK+'\n'+block+'\n# END '+MARK+'\n',0o600)
def firewall(v,wan):
    lines=['#!/bin/sh','set -eu']
    for table,chain in [('filter','AXVPN_IN'),('filter','AXVPN_FWD'),('nat','AXVPN_NAT')]: lines+=['iptables -w -t '+table+' -N '+chain+' 2>/dev/null || true','iptables -w -t '+table+' -F '+chain]
    for table,parent,child in [('filter','INPUT','AXVPN_IN'),('filter','FORWARD','AXVPN_FWD'),('nat','POSTROUTING','AXVPN_NAT')]: lines+=['iptables -w -t '+table+' -C '+parent+' -j '+child+' 2>/dev/null || iptables -w -t '+table+' -I '+parent+' 1 -j '+child]
    if v['vless']:lines+=['iptables -w -A AXVPN_IN -p tcp --dport '+str(v['port'])+' -j ACCEPT']
    if v['wireguard']:lines+=['iptables -w -A AXVPN_IN -p udp --dport '+str(v['wgPort'])+' -j ACCEPT']
    if v['l2tp']:lines+=['iptables -w -A AXVPN_IN -p udp --dport 1701 -j ACCEPT']
    if v.get('publicPanel'):lines+=['iptables -w -A AXVPN_IN -p tcp --dport 7070 -j ACCEPT']
    for subnet,enabled,iface in [(v.get('wgSubnet','10.77.0.0/24'),v['wireguard'],'axvpnwg'),(v.get('l2tpSubnet','10.78.0.0/24'),v['l2tp'],'ppp+')]:
        if not enabled:continue
        lines+=['iptables -w -A AXVPN_IN -i '+iface+' -s '+subnet+' -p icmp -j ACCEPT']
        for dst in ['10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16']:
            lines+=['iptables -w -A AXVPN_FWD -i '+iface+' -s '+subnet+' -d '+dst+' -j REJECT']
        lines+=['iptables -w -A AXVPN_FWD -i '+iface+' -s '+subnet+' -o '+wan+' -j ACCEPT','iptables -w -A AXVPN_FWD -o '+iface+' -d '+subnet+' -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT','iptables -w -t nat -A AXVPN_NAT -s '+subnet+' -o '+wan+' -j MASQUERADE']
    return '\n'.join(lines)+'\n'
def install(v,binary):
    if os.geteuid()!=0: raise SetupError('Нужен root или sudo')
    plan=preflight(v)
    if plan['existing']:
        existing=load_profiles()
        requested={k for k in ('vless','wireguard','l2tp') if v[k]}
        if not requested.issubset(set(plan['services'])): raise SetupError('Управляемый сервер уже настроен с другим набором служб. Сначала импортируйте существующие профили; автоматическое расширение не перезаписывает ключи')
        return existing
    if not any(v[k] for k in ('vless','wireguard','l2tp')): raise SetupError('Выберите хотя бы один сервер')
    if v['vless'] and (not binary or hashlib.sha256(pathlib.Path(binary).read_bytes()).hexdigest()!=v['xraySHA256']): raise SetupError('SHA256 Xray не совпал')
    backups={};services=[];created=False;masked=[];firewall_touched=False;wg_created=False;panel_user_created=False
    for path in ['/etc/ppp/chap-secrets','/etc/sysctl.d/90-axvpn.conf']:
        p=pathlib.Path(path);backups[path]=(p.read_bytes(),p.stat().st_mode&0o777) if p.exists() else None
    old_forward=pathlib.Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
    old_enabled={name:text(['systemctl','is-enabled',name],check=False) in ('enabled','enabled-runtime') for name in ('xl2tpd',)}
    try:
        # New package services can auto-start; they are only stopped when they
        # were absent before this operation. Existing active services were refused.
        had_xl2tpd=shutil.which('xl2tpd') is not None
        if v['l2tp']:
            for name,existed in [('xl2tpd',had_xl2tpd)]:
                if text(['systemctl','is-enabled',name],check=False) not in ('masked','masked-runtime'):run(['systemctl','mask','--runtime',name]);masked.append(name)
        env=os.environ.copy();env.update(DEBIAN_FRONTEND='noninteractive',NEEDRESTART_MODE='l',APT_LISTCHANGES_FRONTEND='none')
        for args in [['apt-get','update'],['apt-get','install','-y','--no-install-recommends']+plan['packages']]:
            p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=600)
            if p.returncode: raise SetupError('Не удалось установить подписанные пакеты дистрибутива')
        if v['l2tp'] and not had_xl2tpd:run(['systemctl','disable','--now','xl2tpd'],check=False)
        for name in masked:run(['systemctl','unmask','--runtime',name])
        masked=[]
        ROOT.mkdir(mode=0o755);created=True;(ROOT/'secrets').mkdir(mode=0o700)
        routes=json.loads(text(['ip','-j','route','get','1.1.1.1']));wan=routes[0]['dev']
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,32}',wan):raise SetupError('Не удалось определить WAN VPS')
        control={}
        result={'host':v['host'],'owner':MARK,'services':plan['services'],'vless':[],'wireguard':[],'l2tp':[]}
        if v['vless']:
            tls_target(v);(ROOT/'current').mkdir(mode=0o755);shutil.copyfile(binary,ROOT/'current/xray');os.chmod(ROOT/'current/xray',0o755)
            pem=ROOT/'secrets/reality.pem';run(['openssl','genpkey','-algorithm','X25519','-out',str(pem)]);os.chmod(pem,0o600)
            private=base64.urlsafe_b64encode(run(['openssl','pkey','-in',str(pem),'-outform','DER']).stdout[-32:]).decode().rstrip('=');public=base64.urlsafe_b64encode(run(['openssl','pkey','-in',str(pem),'-pubout','-outform','DER']).stdout[-32:]).decode().rstrip('=')
            ids=[str(uuid.uuid4()) for _ in range(v['count'])];sids=[secrets.token_hex(8) for _ in ids];config=ROOT/'secrets/xray.json';write(config,json.dumps(reality_config(v,private,ids,sids)))
            run([str(ROOT/'current/xray'),'run','-test','-c',str(config)])
            unit='''# Managed by AxVPN Android v1
[Unit]
Description=AxVPN VLESS REALITY
After=network-online.target axvpn-firewall.service
Wants=network-online.target
[Service]
DynamicUser=yes
LoadCredential=xray.json:/opt/axvpn-server/secrets/xray.json
ExecStart=/opt/axvpn-server/current/xray run -c %d/xray.json
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
StandardOutput=null
StandardError=journal
[Install]
WantedBy=multi-user.target
''';write('/etc/systemd/system/axvpn-xray.service',unit,0o644);services.append('axvpn-xray');result['vless']=links(v,public,ids,sids)
        if v['wireguard']:
            run(['ip','link','add','axvpn-probe','type','wireguard']);run(['ip','link','delete','axvpn-probe'])
            pool=ipaddress.ip_network(v['wgSubnet']);gateway=str(pool.network_address+1)
            private=text(['wg','genkey']);public=text(['wg','pubkey'],data=(private+'\n').encode());control.update(wgPrivateKey=private,wgPublicKey=public,wgGateway=gateway,wgPort=v['wgPort'],wgSubnet=v['wgSubnet']);parts=['[Interface]','Address = '+gateway+'/24','ListenPort = '+str(v['wgPort']),'PrivateKey = '+private]
            for i in range(v['count']):
                key=text(['wg','genkey']);pub=text(['wg','pubkey'],data=(key+'\n').encode());psk=text(['wg','genpsk']);ip=str(pool.network_address+i+2)
                parts+=['','[Peer]','PublicKey = '+pub,'PresharedKey = '+psk,'AllowedIPs = '+ip+'/32'];result['wireguard'].append({'name':'WireGuard '+str(i+1),'host':v['host'],'port':v['wgPort'],'privateKey':key,'clientPublicKey':pub,'publicKey':public,'presharedKey':psk,'address':ip+'/32','gateway':gateway})
            write('/etc/wireguard/axvpnwg.conf','\n'.join(parts)+'\n');services.append('wg-quick@axvpnwg')
            wg_created=True
        if v['l2tp']:
            if not pathlib.Path('/dev/ppp').exists():run(['modprobe','ppp_generic'])
            if not pathlib.Path('/dev/ppp').exists():raise SetupError('Ядро VPS не предоставляет PPP; L2TP недоступен')
            pool=ipaddress.ip_network(v['l2tpSubnet']);gateway=str(pool.network_address+1)
            base=ROOT/'l2tp';base.mkdir(mode=0o700);chap=[];control['l2tpGateway']=gateway
            for i in range(v['count']):
                user='axvpn-'+secrets.token_hex(5);password=secrets.token_urlsafe(24);chap.append('"'+user+'" axvpn-l2tp "'+password+'" *');result['l2tp'].append({'name':'L2TP '+str(i+1),'host':v['host'],'user':user,'password':password,'security':'none','gateway':gateway})
            append_owned('/etc/ppp/chap-secrets','\n'.join(chap))
            write(base/'options','''ipparam axvpn-l2tp
require-mschap-v2
refuse-pap
refuse-chap
refuse-mschap
auth
name axvpn-l2tp
mtu 1360
mru 1360
ms-dns 1.1.1.1
ms-dns 9.9.9.9
nodefaultroute
noccp
noaccomp
nopcomp
lcp-echo-interval 30
lcp-echo-failure 4
''')
            write(base/'xl2tpd.conf','''[global]
port = 1701
[lns default]
ip range = '''+str(pool.network_address+10)+'-'+str(pool.network_address+100)+'''
local ip = '''+gateway+'''
require chap = yes
refuse pap = yes
require authentication = yes
name = axvpn-l2tp
ppp debug = no
pppoptfile = '''+str(base/'options')+'''
length bit = yes
''')
            write('/etc/systemd/system/axvpn-l2tp.service','''# Managed by AxVPN Android v1
[Unit]
Description=AxVPN L2TP without IPsec
After=network-online.target axvpn-firewall.service axvpn-control.service
[Service]
Type=simple
ExecStart=/usr/sbin/xl2tpd -D -c /opt/axvpn-server/l2tp/xl2tpd.conf -p /run/axvpn-l2tp.pid -C /run/axvpn-l2tp-control
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
''',0o644);services+=['axvpn-l2tp']
        if v['wireguard'] or v['l2tp']:
            write('/etc/sysctl.d/90-axvpn.conf','net.ipv4.ip_forward=1\n');run(['sysctl','-w','net.ipv4.ip_forward=1'])
        write(ROOT/'fw.sh',firewall(v,wan),0o700)
        write('/etc/systemd/system/axvpn-firewall.service','''# Managed by AxVPN Android v1
[Unit]
Description=AxVPN managed IPv4 firewall
Before=axvpn-xray.service axvpn-l2tp.service
After=network-online.target
[Service]
Type=oneshot
ExecStart=/opt/axvpn-server/fw.sh
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
''',0o644)
        import server_panel_install
        run(['useradd','--system','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin','axvpn-panel'])
        panel_user_created=True
        server_panel_install.install_panel(sys.modules[__name__],v,result,control,services)
        run(['systemctl','daemon-reload']);services.insert(0,'axvpn-firewall')
        firewall_touched=True
        for name in services:
            run(['systemctl','enable','--now',name])
        for name in services:
            if not active(name):raise SetupError('Не запущена служба '+name)
        write(ROOT/'secrets/profiles.json',json.dumps(result));write(ROOT/'managed.json',json.dumps({'owner':MARK,'services':plan['services'],'schemaVersion':2,'l2tpMode':'plain','configuration':{k:v.get(k,False) for k in ('port','wgPort','sni','count','wgSubnet','l2tpSubnet','publicPanel')},'installed':int(time.time()),'xrayVersion':'26.11.9','distroPackages':text(['dpkg-query','-W','-f=${Package} ${Version}\n']+plan['packages'])}),0o644)
        return result
    except Exception:
        # Undo only resources created by this transaction, preserve installed
        # distro packages/security updates and all unrelated firewall entries.
        for name in masked:run(['systemctl','unmask','--runtime',name],check=False)
        for name in reversed(services):run(['systemctl','disable','--now',name],check=False)
        for name in ['axvpn-xray','axvpn-l2tp','axvpn-firewall','axvpn-control','axvpn-panel']:
            p=pathlib.Path('/etc/systemd/system/'+name+'.service')
            if p.exists() and p.read_text().startswith('# Managed by '+MARK):p.unlink()
        for path,backup in backups.items():
            if backup is None:
                pathlib.Path(path).unlink(missing_ok=True)
            else:write(path,*backup)
        run(['sysctl','-w','net.ipv4.ip_forward='+old_forward],check=False)
        if firewall_touched:
            for table,parent,chain in [('filter','INPUT','AXVPN_IN'),('filter','FORWARD','AXVPN_FWD'),('nat','POSTROUTING','AXVPN_NAT')]:
                run(['iptables','-w','-t',table,'-D',parent,'-j',chain],check=False);run(['iptables','-w','-t',table,'-F',chain],check=False);run(['iptables','-w','-t',table,'-X',chain],check=False)
        if wg_created:run(['wg-quick','down','axvpnwg'],check=False);pathlib.Path('/etc/wireguard/axvpnwg.conf').unlink(missing_ok=True)
        if created:
            for folder in ('ip-up.d','ip-down.d'):pathlib.Path('/etc/ppp',folder,'axvpn-session').unlink(missing_ok=True)
            shutil.rmtree(ROOT)
        if panel_user_created:run(['userdel','axvpn-panel'],check=False)
        run(['systemctl','daemon-reload'],check=False)
        for name,enabled in old_enabled.items():
            if enabled:run(['systemctl','enable',name],check=False)
        raise
def main():
    p=argparse.ArgumentParser();p.add_argument('--request',required=True);p.add_argument('--binary');p.add_argument('--apply',action='store_true');a=p.parse_args();v=request(a.request)
    try:
        if a.apply:
            import fcntl
            lock=os.open('/run/lock/axvpn-android.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise SetupError('Установка AxVPN уже выполняется')
            def interrupted(signum,frame):raise SetupError('Соединение прервано; установка отменена')
            signal.signal(signal.SIGHUP,interrupted);signal.signal(signal.SIGTERM,interrupted)
            result=install(v,a.binary)
        else:result=preflight(v)
        print(json.dumps({'ok':True,'result':result},ensure_ascii=False))
    except Exception as e:print(json.dumps({'ok':False,'error':str(e) if isinstance(e,SetupError) else 'Шаг не завершён; свои изменения отменены, проверьте условия установки'},ensure_ascii=False));sys.exit(1)
if __name__=='__main__':main()
