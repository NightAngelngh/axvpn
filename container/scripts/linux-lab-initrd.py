from pathlib import Path
import gzip,stat,tarfile,io
import argparse
ap=argparse.ArgumentParser(description="Create a disposable isolated AMD64 QEMU test initrd; never run this init on a host")
ap.add_argument('--modules',required=True,type=Path,help='Directory containing kernel-version/ and its kernel modules')
ap.add_argument('--output',type=Path,default=Path('build/lab'))
args=ap.parse_args();args.output.mkdir(parents=True,exist_ok=True)
ROOT=Path(__file__).resolve().parents[1]
out=bytearray();ino=1;seen=set()
def add(name,data=b'',mode=stat.S_IFREG|0o755,rmajor=0,rminor=0):
 global ino
 name=name.strip('/')
 if name in seen:return
 if '/' in name:add(name.rsplit('/',1)[0],mode=stat.S_IFDIR|0o755)
 seen.add(name);n=name.encode()+b'\0';vals=[ino,mode,0,0,1,0,len(data),0,0,rmajor,rminor,len(n),0];ino+=1
 out.extend(b'070701'+''.join('%08x'%v for v in vals).encode()+n);out.extend(b'\0'*((-len(out))%4));out.extend(data);out.extend(b'\0'*((-len(out))%4))
for d in ['bin','dev','proc','sys','tmp','run','data','etc','etc/ssl/certs']:add(d,mode=stat.S_IFDIR|0o755)
with tarfile.open(ROOT/'build/amd64/busybox-rootfs.tar') as tf:
 for m in tf:
  if m.isdir():add(m.name,mode=stat.S_IFDIR|m.mode)
  elif m.issym():add(m.name,m.linkname.encode(),stat.S_IFLNK|m.mode)
  elif m.isfile():add(m.name,tf.extractfile(m).read(),stat.S_IFREG|m.mode)
for name,src in {'axvpn':ROOT/'build/amd64/axvpn','axvpn-tests':args.output/'axvpn-tests','labserver':args.output/'labserver','fixture-core':args.output/'fixture-core','sing-box':ROOT/'build/amd64/sing-box','xray':ROOT/'build/amd64/xray'}.items():add('bin/'+name,Path(src).read_bytes())
modules=args.modules
for f in modules.rglob('*'):
 if f.is_file():add('lib/modules/'+f.relative_to(modules).as_posix(),f.read_bytes(),stat.S_IFREG|0o644)
add('etc/ssl/certs/ca-certificates.crt',(ROOT/'vendor/ca-certificates.crt').read_bytes())
add('etc/axvpn-system-lab',b'qemu-isolated\n',stat.S_IFREG|0o644)
add('dev/console',mode=stat.S_IFCHR|0o600,rmajor=5,rminor=1)
script='''#!/bin/sh
export PATH=/bin
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t tmpfs -o size=64m tmpfs /run
/bin/busybox mount -t tmpfs -o size=128m tmpfs /tmp
for m in virtio_pci virtio_blk tun veth crc32c_generic ext4; do /bin/busybox modprobe "$m"; done
sleep 1
if ! /bin/busybox mount -t ext4 /dev/vda /data; then /bin/busybox mke2fs -F /dev/vda; /bin/busybox mount -t ext4 /dev/vda /data; fi
export AXVPN_SYSTEM_LAB=1
unset AXVPN_DEV_HTTP
export AXVPN_TEST_CORE=/bin/sing-box
export AXVPN_TEST_SERVER_CORE=/bin/fixture-core
export AXVPN_TEST_XRAY=/bin/xray
echo AXVPN_KERNEL_LAB_START
/bin/labserver &
sleep 1
pattern="^TestLinux"
case "$(cat /proc/cmdline)" in *axvpn_power_loss=1*) pattern="^TestLinuxPowerLossPersistence$";; esac
/bin/axvpn-tests -test.run="$pattern" -test.v -test.timeout=600s
result=$?
echo AXVPN_KERNEL_LAB_RESULT=$result
/bin/busybox poweroff -fn
'''
add('init',script.encode());add('TRAILER!!!',mode=0)
(args.output/'system.cpio.gz').write_bytes(gzip.compress(bytes(out),compresslevel=1,mtime=0))
disk=(args.output/'data.img')
if not disk.exists():
 with disk.open('wb') as f:f.truncate(16*1024*1024)
print('initrd',len(out))





