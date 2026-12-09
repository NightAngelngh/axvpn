"""Offline audit of packaged clean image checksums and prohibited runtime files."""
import ast,gzip,hashlib,io,json,pathlib,tarfile,zipfile
root=pathlib.Path(__file__).resolve().parents[1];assets=root/'app/src/main/assets'
manifest=json.loads((assets/'images.json').read_text())
assert manifest['clean'] is True
for path in assets.glob('*.py'):ast.parse(path.read_text(encoding='utf8'),filename=str(path))
for arch in ('arm64','amd64','armv5'):
 data=(assets/'images'/(arch+'.tar.gz')).read_bytes();spec=manifest[arch]
 assert hashlib.sha256(data).hexdigest()==spec['gzipSHA256'],arch+' gzip'
 raw=gzip.decompress(data);assert hashlib.sha256(raw).hexdigest()==spec['tarSHA256'],arch+' tar'
 with tarfile.open(fileobj=io.BytesIO(raw)) as image:
  layers=[p for p in image if p.name.split('/')[-1]=='layer.tar']
  assert layers,arch+' layer missing'
  for layer in layers:
   with tarfile.open(fileobj=image.extractfile(layer)) as fs:
    for item in fs:
     name=item.name.removeprefix('./').lstrip('/')
     assert not (name.startswith('data/') or name.endswith(('.db','.sqlite','.key','.pem'))),arch+' runtime state'
     if name=='bin/xray':assert hashlib.sha256(fs.extractfile(item).read()).hexdigest()==spec['xraySHA256']
 print('PASS clean image',arch)
apk=root/'dist/AxVPN-Master-0.1.6.apk'
with zipfile.ZipFile(apk) as z:
 for entry in z.infolist():assert '\\' not in entry.orig_filename,entry.orig_filename
 for name in z.namelist():assert not name.endswith(('.jks','.keystore','.pyc')) and 'request.json' not in name and 'shared_prefs/' not in name,name
 for path in assets.rglob('*'):
  if path.is_file():assert z.read('assets/'+path.relative_to(assets).as_posix())==path.read_bytes(),str(path)
print('PASS APK assets match source; no signing keys or runtime request/preferences')
