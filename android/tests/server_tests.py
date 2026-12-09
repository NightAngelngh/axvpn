"""Pure render/preflight tests. Never executes provisioning or system commands."""
import base64, importlib.util, json, pathlib, tempfile, unittest
from unittest.mock import patch

BASE=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('provision',BASE/'app/src/main/assets/server_provision.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def desired(**changes):
    return dict(host='8.8.8.8',sni='www.cloudflare.com',count=3,port=443,wgPort=51820,vless=True,wireguard=True,l2tp=True,**changes)

class ProvisionTests(unittest.TestCase):
    def test_reality_config_and_links(self):
        v=desired();private=base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('=')
        ids=['00000000-0000-4000-8000-00000000000'+str(i) for i in range(1,4)];sids=['0123456789abcdef','1123456789abcdef','2123456789abcdef']
        c=m.reality_config(v,private,ids,sids);inbound=c['inbounds'][0]
        self.assertEqual(inbound['protocol'],'vless');self.assertEqual(inbound['streamSettings']['security'],'reality');self.assertEqual(len(inbound['settings']['clients']),3)
        self.assertTrue(all(p['flow']=='xtls-rprx-vision' for p in inbound['settings']['clients']))
        self.assertEqual(c['outbounds'][1]['protocol'],'blackhole');self.assertNotIn('geoip:',json.dumps(c));self.assertNotIn('socks',json.dumps(c))
        links=m.links(v,'public-key',ids,sids);self.assertEqual(len(set(links)),3);self.assertTrue(all('security=reality' in s and 'flow=xtls-rprx-vision' in s for s in links));self.assertTrue(all(private not in s for s in links))
        self.generated=c
    def test_firewall_is_scoped_plain_l2tp(self):
        s=m.firewall(desired(),'eth0')
        self.assertIn('-F AXVPN_IN',s);self.assertNotIn('iptables -F\n',s);self.assertNotIn(' -P ',s)
        self.assertIn('--dport 1701 -j ACCEPT',s);self.assertNotIn('ipsec',s);self.assertNotIn('500,4500',s)
        self.assertIn('-i axvpnwg -s 10.77.0.0/24 -o eth0',s);self.assertIn('-i ppp+ -s 10.78.0.0/24 -o eth0',s)
        self.assertNotIn(' -A INPUT -j ACCEPT',s)
    def test_vless_only_does_not_open_other_protocols(self):
        v=desired();v.update(wireguard=False,l2tp=False);s=m.firewall(v,'ens3')
        self.assertNotIn('51820',s);self.assertNotIn('1701',s);self.assertNotIn('500,4500',s);self.assertNotIn('MASQUERADE',s)
    def test_input_validation(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'request.json'
            for changes in [{'host':'127.0.0.1'},{'host':'169.254.169.254'},{'sni':'www.example.org; reboot'},{'count':11},{'wgPort':0},{'port':70000}]:
                v=desired();v.update(changes);p.write_text(json.dumps(v),encoding='utf8')
                with self.assertRaises((m.SetupError,ValueError)):m.request(p)
            p.write_text(json.dumps(desired()),encoding='utf8');self.assertEqual(m.request(p)['count'],3)
    def preflight(self,ss):
        with tempfile.TemporaryDirectory() as d,patch.object(m,'ROOT',pathlib.Path(d)/'fresh'),patch.object(m,'distro',return_value=({'PRETTY_NAME':'Ubuntu24.04'},'amd64')),patch.object(m,'active',return_value=False),patch.object(m.shutil,'which',return_value=None),patch.object(m,'text',side_effect=lambda args,**kw:ss if args[0]=='ss' else '[]' if args[:3]==['ip','-j','route'] else ''):
            return m.preflight(desired())
    def test_busy_ports_refused_before_writes(self):
        for proto,port in [('tcp',443),('tcp',7070),('udp',51820),('udp',1701)]:
            with self.subTest(port=port),self.assertRaises(m.SetupError):self.preflight(f'{proto} LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*')
    def test_plan_covers_requested_services(self):
        p=self.preflight('');self.assertEqual(set(p['services']),{'vless','wireguard','l2tp'});self.assertNotIn('strongswan-starter',p['packages']);self.assertIn('wireguard-tools',p['packages']);self.assertIn('1701/udp',p['ports'])
    def test_append_preserves_previous_data(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'existing';p.write_text('original-user entry\n',encoding='utf8');m.append_owned(str(p),'new managed entry');self.assertIn('original-user entry',p.read_text());self.assertIn('new managed entry',p.read_text())
            with self.assertRaises(m.SetupError):m.append_owned(str(p),'duplicate')

if __name__=='__main__':unittest.main(verbosity=2)
