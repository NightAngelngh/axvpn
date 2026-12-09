"""Local database/authorization/rollback tests. No OS services, keys or remote hosts."""
import base64,hashlib,importlib.util,json,pathlib,tempfile,unittest
from unittest.mock import patch
BASE=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('agent',BASE/'app/src/main/assets/server_agent.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class AgentTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name);secret=self.root/'secrets';secret.mkdir();salt=b'0'*16
  self.model={'host':'8.8.8.8','services':['wireguard'],'wireguard':[],'vless':[],'l2tp':[],'panel':{'password':'initial-test-password'}}
  auth={'salt':base64.b64encode(salt).decode(),'hash':base64.b64encode(hashlib.pbkdf2_hmac('sha256',b'initial-test-password',salt,210000)).decode()}
  for name,value in [('profiles',self.model),('panel',auth),('agent',{'wgSubnet':'10.77.0.0/24','wgPort':51820,'wgPublicKey':'server-key','wgGateway':'10.77.0.1'})]:(secret/(name+'.json')).write_text(json.dumps(value),encoding='utf8')
  self.files=patch.object(m.Agent,'apply_files');self.apply=self.files.start();self.agent=m.Agent(self.root)
  self.session=self.agent.dispatch({'op':'login','password':'initial-test-password','ip':'local'},100)
 def tearDown(self):self.agent.db.close();self.files.stop();self.tmp.cleanup()
 def call(self,op,**kw):return self.agent.dispatch(dict(op=op,session=self.session['token'],csrf=self.session['csrf'],**kw),100)
 def test_auth_csrf_rate_and_plain_security(self):
  with self.assertRaises(m.Error):self.agent.dispatch({'op':'config'},100)
  with self.assertRaises(m.Error):self.agent.dispatch({'op':'create','session':self.session['token'],'csrf':'bad'},100)
  for _ in range(6):
   with self.assertRaises(m.Error):self.agent.dispatch({'op':'login','password':'bad','ip':'attacker'},100)
  with self.assertRaises(m.Error):self.agent.dispatch({'op':'login','password':'initial-test-password','ip':'attacker'},100)
 def test_create_export_delete_and_restart(self):
  with patch.object(m,'run',side_effect=['private-test','public-test','psk-test']):r=self.call('create',type='wireguard',name='Телефон')
  profile=self.agent.get('profiles')['wireguard'][0];self.assertEqual(profile['address'],'10.77.0.2/32');self.assertEqual(profile['clientPublicKey'],'public-test')
  exported=self.call('config',id=r['id']);self.assertIn('PrivateKey = private-test',exported['text']);self.assertIn('AllowedIPs = 0.0.0.0/0',exported['text'])
  metadata=self.agent.metadata(self.agent.get('profiles'));self.assertNotIn('private-test',json.dumps(metadata));self.assertEqual(metadata[0]['name'],'Телефон')
  self.agent.db.close();self.agent=m.Agent(self.root);self.session=self.agent.dispatch({'op':'login','password':'initial-test-password','ip':'local'},100)
  self.assertEqual(len(self.agent.get('profiles')['wireguard']),1);self.call('delete',id=r['id']);self.assertEqual(self.agent.get('profiles')['wireguard'],[])
 def test_failed_runtime_apply_restores_database(self):
  self.apply.side_effect=[RuntimeError('injected'),None]
  with patch.object(m,'run',side_effect=['private-test','public-test','psk-test']),self.assertRaises(m.Error):self.call('create',type='wireguard',name='fail')
  self.assertEqual(self.agent.get('profiles')['wireguard'],[]);self.assertEqual(self.apply.call_count,3)
 def test_password_commit_invalidates_other_sessions(self):
  other=self.agent.dispatch({'op':'login','password':'initial-test-password','ip':'other'},100)
  self.call('password',current='initial-test-password',password='replacement-test-password')
  self.assertTrue(self.agent.authenticate('replacement-test-password'));self.assertFalse(self.agent.authenticate('initial-test-password'))
  with self.assertRaises(m.Error):self.agent.dispatch({'op':'state','session':other['token']},100)
  self.agent.db.close();self.agent=m.Agent(self.root);self.assertTrue(self.agent.authenticate('replacement-test-password'))
 def test_ppp_block_preserves_foreign_before_and_after(self):
  old='first other secret *\n# BEGIN '+m.MARK+'\nold managed secret *\n# END '+m.MARK+'\nlast other secret *\n'
  output=m.chap_text(old,{'l2tp':[{'user':'new','password':'a"b\\c'}]});self.assertIn('first other',output);self.assertIn('last other',output);self.assertNotIn('old managed',output);self.assertIn('"a\\"b\\\\c"',output)
  with self.assertRaises(m.Error):m.chap_text('foreign only',{'l2tp':[]})
 def test_unsupported_and_untrusted_content(self):
  for data in [dict(type='wireguard',name='bad\nname'),dict(type='wireguard',name=123),dict(type='shell',name='x'),dict(type='l2tp',name='x')]:
   with self.assertRaises(m.Error):self.call('create',**data)
if __name__=='__main__':unittest.main(verbosity=2)
