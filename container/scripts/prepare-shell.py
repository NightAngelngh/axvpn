"""Prepare pinned static BusyBox and a deterministic shell layer, offline by default."""
import argparse, hashlib, io, json, struct, tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def ar(data):
 if data[:8]!=b'!<arch>\n':raise ValueError('Not a Debian ar archive')
 pos=8
 while pos<len(data):
  h=data[pos:pos+60]
  if len(h)!=60 or h[58:60]!=b'`\n':raise ValueError('Invalid ar member')
  name=h[:16].decode('ascii').strip().rstrip('/');size=int(h[48:58]);pos+=60
  body=data[pos:pos+size]
  if len(body)!=size:raise ValueError('Truncated ar member')
  yield name,body;pos+=size+(size%2)
def elf_check(b,arch):
 if b[:7]!=b'\x7fELF'+bytes([1 if arch.startswith('armv') else 2,1,1]):raise ValueError('Wrong ELF class or endian')
 machine=struct.unpack_from('<H',b,18)[0]
 if machine!=({'amd64':62,'arm64':183,'armv5':40,'armv7':40}[arch]):raise ValueError('Wrong ELF machine')
 bits=b[4];phoff=struct.unpack_from('<I' if bits==1 else '<Q',b,28 if bits==1 else 32)[0];entsize,count=struct.unpack_from('<HH',b,42 if bits==1 else 54)
 if any(struct.unpack_from('<I',b,phoff+i*entsize)[0]==3 for i in range(count)):raise ValueError('Dynamic interpreter is forbidden')
 if arch.startswith('armv'):
  flags=struct.unpack_from('<I',b,36)[0]
  if flags&0x400 or flags>>24!=5:raise ValueError('Need soft-float ARM EABI5')
  shoff=struct.unpack_from('<I',b,32)[0];shsize,shcount=struct.unpack_from('<HH',b,46)
  cpu_arch=None
  for i in range(shcount):
   section=struct.unpack_from('<10I',b,shoff+i*shsize)
   if section[1]!=0x70000003:continue
   attributes=b[section[4]:section[4]+section[5]]
   if attributes[:1]!=b'A':raise ValueError('Invalid ARM attributes')
   pos=attributes.index(b'\0',5)+1
   if attributes[pos]!=1:raise ValueError('Missing ARM file attributes')
   pos+=5
   def uleb():
    nonlocal pos
    value=0;shift=0
    while True:
     byte=attributes[pos];pos+=1;value|=(byte&127)<<shift
     if byte<128:return value
     shift+=7
   while pos<len(attributes):
    tag=uleb()
    if tag in (4,5):pos=attributes.index(b'\0',pos)+1
    elif tag==6:cpu_arch=uleb();break
    else:uleb()
  if cpu_arch is None or cpu_arch>5:raise ValueError('ARMv5-compatible instructions required')

def build(arch):
 lock=json.loads((ROOT/'shell.lock.json').read_text());spec=lock['architectures'][arch];vendor=ROOT/'vendor/shell'
 for source in lock['sources']:
  if sha((vendor/source['file']).read_bytes())!=source['sha256']:raise ValueError('Corresponding source checksum mismatch')
 deb=(vendor/spec['file']).read_bytes()
 if sha(deb)!=spec['sha256']:raise ValueError('Debian package checksum mismatch')
 binary=None;copyright=None
 for name,body in ar(deb):
  if name.startswith('data.tar'):
   with tarfile.open(fileobj=io.BytesIO(body)) as t:
    for h in t:
     n=h.name.removeprefix('./')
     if n in ('bin/busybox','usr/bin/busybox'):binary=t.extractfile(h).read()
     if n=='usr/share/doc/busybox-static/copyright':copyright=t.extractfile(h).read()
 if binary is None or sha(binary)!=spec['binarySHA256'] or len(binary)!=spec['binaryBytes']:raise ValueError('BusyBox binary mismatch')
 elf_check(binary,arch)
 dest=ROOT/'build'/arch;dest.mkdir(parents=True,exist_ok=True);(dest/'busybox').write_bytes(binary)
 with tarfile.open(dest/'busybox-rootfs.tar','w',format=tarfile.USTAR_FORMAT) as t:
  def regular(name,data,mode=0o644):
   h=tarfile.TarInfo(name);h.size=len(data);h.mode=mode;t.addfile(h,io.BytesIO(data))
  for name,mode in [('bin',0o755),('licenses',0o755),('proc',0o755),('sys',0o755),('dev',0o755),('tmp',0o1777)]:
   h=tarfile.TarInfo(name+'/');h.type=tarfile.DIRTYPE;h.mode=mode;t.addfile(h)
  regular('bin/busybox',binary,0o755)
  for name in lock['applets']:
   if not name or '/' in name or name in ('.','..'):raise ValueError('Unsafe applet path')
   h=tarfile.TarInfo('bin/'+name);h.type=tarfile.SYMTYPE;h.linkname='busybox';h.mode=0o777;t.addfile(h)
  if copyright is None:raise ValueError('Missing Debian copyright')
  regular('licenses/BusyBox-COPYRIGHT',copyright)
  for name in ['BusyBox-GPL-2.0.txt','glibc-COPYING.LIB','glibc-COPYRIGHT']:regular('licenses/'+name,(vendor/name).read_bytes())
  regular('licenses/shell.lock.json',(ROOT/'shell.lock.json').read_bytes())
 print('Prepared static shell',arch,len(binary),'bytes; SHA256',sha(binary))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('architectures',nargs='+',choices=['armv5','armv7','arm64','amd64']);a=p.parse_args()
 for arch in a.architectures:build(arch)
