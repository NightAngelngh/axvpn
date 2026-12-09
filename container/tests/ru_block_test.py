import importlib.util, unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('ru',Path(__file__).resolve().parents[1]/'scripts/make_ru_block.py');ru=importlib.util.module_from_spec(spec);spec.loader.exec_module(ru)
VALID=''.join('8.8.%d.0/24\n'%i for i in range(10)).encode()
class ImportSafety(unittest.TestCase):
 def test_preserve_ranges_and_deduplicate(self):
  nets,rows=ru.parse(VALID+b'8.8.0.0/24\n');self.assertEqual(rows,11);self.assertEqual([str(n) for n in nets],['8.8.%d.0/24'%i for i in range(10)])
 def test_untrusted_content(self):
  for invalid in (b'1.2.3.0/24; /system/reboot',b'<html>error</html>',b'2001:db8::/32',b'10.0.0.0/8',b'8.0.0.0/6'):
   with self.subTest(invalid=invalid),self.assertRaises(ValueError):ru.parse(VALID+invalid)
 def test_normalize_like_android(self):
  audit=[];nets,_=ru.parse(VALID+b'31.135.244.0/21\n',audit);self.assertIn("31.135.240.0/21",[str(n) for n in nets]);self.assertEqual(len(audit),1)
 def test_limits(self):
  with self.assertRaises(ValueError):ru.parse(b'x'*(ru.LIMIT+1))
  with self.assertRaises(ValueError):ru.parse(b'8.8.8.0/24\n')
 def test_list_name_injection(self):
  with self.assertRaises(ValueError):ru.render([], 'RU"; /system/reboot','a'*64)
 def test_inert_import(self):
  nets,_=ru.parse(VALID);text=ru.render(nets,'RU_BLOCK','a'*64).decode();self.assertIn('List already exists',text);self.assertIn('!= 10)',text)
  for line in text.splitlines():
   if line.startswith('/'):self.assertTrue(line.startswith('/ip/firewall/address-list/add '))
  self.assertNotIn('/routing/',text);self.assertNotIn('/system/',text)
if __name__=='__main__':unittest.main()
