package com.axvpn.mobile;

import android.content.Context;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPInputStream;

public final class ImageStore {
 private final Context context;public final JSONObject manifest;
 public ImageStore(Context c)throws Exception{context=c;try(InputStream in=c.getAssets().open("images.json")){manifest=new JSONObject(Util.text(in,65536));}}
 public static JSONObject selectSpec(JSONObject manifest,String arch)throws Exception{if(!java.util.Arrays.asList("arm64","amd64","armv5").contains(arch))throw new IOException("Архитектура "+arch+" не поддерживается комплектом образов");JSONObject spec=manifest.optJSONObject(arch);if(spec==null)throw new IOException("В приложении отсутствует образ "+arch+"; установите полную актуальную сборку");return spec;}
 public JSONObject spec(String arch)throws Exception{return selectSpec(manifest,arch);}
 public File tar(String arch,Remote.Progress progress)throws Exception{return extractTarFromApk(new File(context.getApplicationInfo().sourceDir),context.getCacheDir(),spec(arch),arch,progress);}
 static InputStream openApkAsset(File apk,String name)throws Exception{if(name.contains("..")||name.startsWith("/"))throw new IOException("Неверный путь ресурса");final java.util.zip.ZipFile zip=new java.util.zip.ZipFile(apk);java.util.zip.ZipEntry entry=zip.getEntry("assets/"+name);if(entry==null){zip.close();throw new IOException("В установленном APK отсутствует ресурс "+name+". Установите полную сборку приложения поверх текущей");}try{return new FilterInputStream(zip.getInputStream(entry)){@Override public void close()throws IOException{try{super.close();}finally{zip.close();}}};}catch(Exception e){zip.close();throw e;}}
 public static File extractTarFromApk(File apk,File cache,JSONObject spec,String arch,Remote.Progress progress)throws Exception{
  if(!java.util.Arrays.asList("armv5","arm64","amd64").contains(arch))throw new IOException("Нет образа для "+arch);File target=new File(cache,"axvpn-0.3.2-"+arch+".tar");
  progress.update("Проверка кэша образа "+arch);if(target.exists()&&Util.sha(target).equals(spec.getString("tarSHA256"))){progress.update("Образ "+arch+" готов в кэше");return target;}
  if(cache.getUsableSpace()<180L*1024*1024)throw new IOException("На телефоне нужно не менее180МиБ свободного места");File gz=new File(cache,"image-"+arch+".gz.new"),tmp=new File(target.getPath()+".new");
  try{
   progress.update("Чтение образа "+arch+" из APK");try(InputStream in=openApkAsset(apk,"images/"+arch+".tar.gz");OutputStream out=new FileOutputStream(gz)){copyProgress(in,out,32L*1024*1024,spec.optLong("gzipBytes",0),"Чтение "+arch,progress);}
   progress.update("Проверка SHA256 архива "+arch);if(!Util.sha(gz).equals(spec.getString("gzipSHA256")))throw new IOException("Архив образа повреждён; установите полную сборку приложения");
   try(InputStream in=new GZIPInputStream(new BufferedInputStream(new FileInputStream(gz)));OutputStream out=new BufferedOutputStream(new FileOutputStream(tmp))){copyProgress(in,out,80L*1024*1024,spec.optLong("tarBytes",0),"Распаковка "+arch,progress);}
   progress.update("Проверка SHA256 распакованного образа "+arch);if(!Util.sha(tmp).equals(spec.getString("tarSHA256")))throw new IOException("Контрольная сумма TAR не совпала");
   java.nio.file.Files.move(tmp.toPath(),target.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);progress.update("Образ "+arch+" подготовлен; далее передача на роутер");return target;
  }finally{gz.delete();tmp.delete();}
 }
 static void copyProgress(InputStream in,OutputStream out,long limit,long expected,String phase,Remote.Progress progress)throws Exception{byte[] bytes=new byte[65536];long total=0,last=0;int n;while((n=in.read(bytes))!=-1){if(progress.canceled())throw new IOException("Подготовка образа отменена");total+=n;if(total>limit)throw new IOException("Образ превышает лимит размера");out.write(bytes,0,n);long now=System.nanoTime();if(now-last>500000000L){progress.update(phase+": "+(expected>0?Math.min(99,total*100/expected)+"%":(total>>20)+" МиБ"));last=now;}}progress.update(phase+": готово ("+(total>>20)+" МиБ)");}
 public File xray(String arch,Remote.Progress progress)throws Exception{File f=new File(context.getCacheDir(),"xray-"+arch);if(f.exists()&&Util.sha(f).equals(spec(arch).getString("xraySHA256")))return f;File tar=tar(arch,progress);try(InputStream in=new BufferedInputStream(new FileInputStream(tar))){extract(in,"layer.tar",layer->{extract(layer,"bin/xray",binary->{try(OutputStream out=new FileOutputStream(f)){copy(binary,out,40L*1024*1024,progress);}});});}if(!f.exists()||!Util.sha(f).equals(spec(arch).getString("xraySHA256")))throw new IOException("Xray не прошёл проверку SHA256");return f;}
 public String asset(String name)throws Exception{try(InputStream in=context.getAssets().open(name)){return Util.text(in,512*1024);}}
 interface Entry {void use(InputStream in)throws Exception;}
 static void extract(InputStream in,String wanted,Entry callback)throws Exception{byte[] h=new byte[512];while(true){int n=readBlock(in,h);if(n==0)break;if(n!=512)throw new IOException("Обрезанный TAR");String name=new String(h,0,100,StandardCharsets.US_ASCII).split("\0",2)[0];if(name.isEmpty())break;long size=Long.parseLong(new String(h,124,12,StandardCharsets.US_ASCII).replace("\0","").trim(),8);if(size<0||size>80L*1024*1024)throw new IOException("Превышен лимит TAR");Bounded entry=new Bounded(in,size);if(name.equals(wanted)){callback.use(entry);return;}drain(entry);long pad=(512-size%512)%512;for(long k=0;k<pad;k++)if(in.read()<0)throw new EOFException();}throw new IOException("Файл отсутствует в образе");}
 static int readBlock(InputStream in,byte[] b)throws IOException{int p=0,n;while(p<b.length&&(n=in.read(b,p,b.length-p))!=-1)p+=n;return p;}
 static void drain(InputStream in)throws IOException{byte[] b=new byte[32768];while(in.read(b)!=-1){}}
 static class Bounded extends InputStream {final InputStream in;long left;Bounded(InputStream i,long l){in=i;left=l;}public int read()throws IOException{if(left==0)return -1;int b=in.read();if(b<0)throw new EOFException();left--;return b;}public int read(byte[] b,int o,int n)throws IOException{if(left==0)return -1;int count=in.read(b,o,(int)Math.min(n,left));if(count<0)throw new EOFException();left-=count;return count;}}
 static void copy(InputStream in,OutputStream out,long limit,Remote.Progress p)throws Exception{byte[] b=new byte[32768];long total=0;int n;while((n=in.read(b))!=-1){if(p.canceled())throw new IOException("Операция отменена");total+=n;if(total>limit)throw new IOException("Превышен лимит файла");out.write(b,0,n);}}
}
