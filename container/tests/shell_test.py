import importlib.util,io,json,struct,tarfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('shell',ROOT/'scripts/prepare-shell.py');shell=importlib.util.module_from_spec(spec);spec.loader.exec_module(shell)
class ShellImageTests(unittest.TestCase):
 def test_static_and_architecture(self):
  for arch in ['amd64','arm64','armv5','armv7']:
   with self.subTest(arch=arch):shell.elf_check((ROOT/'build'/arch/'busybox').read_bytes(),arch)
 def test_wrong_architecture_rejected(self):
  with self.assertRaises(ValueError):shell.elf_check((ROOT/'build/amd64/busybox').read_bytes(),'arm64')
 def test_hard_float_rejected(self):
  b=bytearray((ROOT/'build/armv5/busybox').read_bytes());flags=struct.unpack_from('<I',b,36)[0];struct.pack_into('<I',b,36,flags|0x400)
  with self.assertRaises(ValueError):shell.elf_check(b,'armv5')
 def test_shell_layer(self):
  for arch in ['amd64','arm64','armv5','armv7']:
   with self.subTest(arch=arch),tarfile.open(ROOT/'build'/arch/'busybox-rootfs.tar') as t:
    sh=t.getmember('bin/sh');self.assertTrue(sh.issym());self.assertEqual(sh.linkname,'busybox');self.assertEqual(t.getmember('bin/busybox').mode,0o755)
    for name in ['ip','ps','netstat','wget','nslookup']:self.assertEqual(t.getmember('bin/'+name).linkname,'busybox')
    for name in ['BusyBox-COPYRIGHT','BusyBox-GPL-2.0.txt','glibc-COPYING.LIB','glibc-COPYRIGHT','shell.lock.json']:self.assertGreater(t.getmember('licenses/'+name).size,0)
if __name__=='__main__':unittest.main()
