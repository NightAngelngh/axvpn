"""Called only inside the install transaction; files are staged by Android."""
import base64, hashlib, json, os, pathlib, secrets, shutil
def install_panel(m,v,result,config,services):
    root=m.ROOT;stage=pathlib.Path(__file__).parent
    for name in ('server_agent.py','server_frontend.py'):shutil.copyfile(stage/name,root/name);os.chmod(root/name,0o644)
    (root/'web').mkdir(mode=0o755)
    for name in ('server.html','server.js','server.css'):shutil.copyfile(stage/name,root/'web'/name);os.chmod(root/'web'/name,0o644)
    if v['l2tp']:
        for folder in ('ip-up.d','ip-down.d'):
            target=pathlib.Path('/etc/ppp')/folder/'axvpn-session';shutil.copyfile(stage/'ppp_hook.py',target);os.chmod(target,0o755)
    key=root/'secrets/tls.key';cert=root/'secrets/tls.crt'
    m.run(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-days','825','-subj','/CN=AxVPN Server','-addext','subjectAltName=IP:'+v['host']+',IP:127.0.0.1,DNS:localhost','-keyout',str(key),'-out',str(cert)])
    os.chmod(key,0o600);os.chmod(cert,0o600)
    fingerprint=hashlib.sha256(m.run(['openssl','x509','-in',str(cert),'-outform','DER']).stdout).hexdigest()
    password=secrets.token_urlsafe(20);salt=secrets.token_bytes(16)
    auth={'salt':base64.b64encode(salt).decode(),'hash':base64.b64encode(hashlib.pbkdf2_hmac('sha256',password.encode(),salt,210000)).decode()}
    result['panel']={'user':'admin','password':password,'url':'https://'+v['host']+':7070','certificateSHA256':fingerprint,'public':v.get('publicPanel',False)}
    m.write(root/'secrets/panel.json',json.dumps(auth));m.write(root/'secrets/agent.json',json.dumps(config));m.write(root/'secrets/profiles.json',json.dumps(result));m.write(root/'panel-public.json',json.dumps({'public':v.get('publicPanel',False)}),0o644)
    unit='''# Managed by AxVPN Android v1
[Unit]
Description=AxVPN privileged local profile broker
After=network-online.target axvpn-firewall.service
Before=axvpn-panel.service wg-quick@axvpnwg.service axvpn-l2tp.service
[Service]
Type=simple
User=root
Group=axvpn-panel
UMask=0077
RuntimeDirectory=axvpn-server
RuntimeDirectoryMode=0750
ExecStart=/usr/bin/python3 /opt/axvpn-server/server_agent.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/opt/axvpn-server/secrets -/etc/wireguard -/etc/ppp /run/axvpn-server
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
'''
    m.write('/etc/systemd/system/axvpn-control.service',unit,0o644)
    m.write('/etc/systemd/system/axvpn-panel.service','''# Managed by AxVPN Android v1
[Unit]
Description=AxVPN HTTPS server panel
After=axvpn-control.service
Requires=axvpn-control.service
[Service]
User=axvpn-panel
Group=axvpn-panel
LoadCredential=tls.key:/opt/axvpn-server/secrets/tls.key
LoadCredential=tls.crt:/opt/axvpn-server/secrets/tls.crt
ExecStart=/usr/bin/python3 /opt/axvpn-server/server_frontend.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectSystem=strict
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
''',0o644)
    services.insert(0,'axvpn-control');services.append('axvpn-panel')
