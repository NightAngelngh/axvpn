#!/usr/bin/python3
import json,os,socket,sys
if os.environ.get('IPPARAM',os.environ.get('PPP_IPPARAM',''))=='axvpn-l2tp':
    try:
        data={'op':'ppp_up' if 'ip-up' in sys.argv[0] else 'ppp_down','iface':os.environ.get('IFNAME',os.environ.get('PPP_IFACE','')),'user':os.environ['PEERNAME'],'pid':int(os.environ['PPPD_PID'])}
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:s.settimeout(3);s.connect('/run/axvpn-server/control.sock');s.sendall(json.dumps(data).encode()+b'\n');s.recv(4096)
    except Exception:pass
