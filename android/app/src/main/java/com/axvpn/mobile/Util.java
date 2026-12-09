package com.axvpn.mobile;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;

public final class Util {
 private Util(){}
 public static final String OWNER="AxVPN Android v1";
 public static String ros(String value){if(value==null||value.length()>4096)throw new IllegalArgumentException("Недопустимое значение");for(char c:value.toCharArray())if(c<32||c==127)throw new IllegalArgumentException("Управляющий символ");StringBuilder s=new StringBuilder("\"");for(byte raw:value.getBytes(StandardCharsets.UTF_8)){int c=raw&255;if(c>=128){s.append('\\').append("0123456789ABCDEF".charAt(c>>>4)).append("0123456789ABCDEF".charAt(c&15));continue;}if(c=='\\'||c=='\"'||c=='$')s.append('\\');s.append((char)c);}return s.append('"').toString();}
 public static String sh(String s){if(s.indexOf('\0')>=0)throw new IllegalArgumentException("Недопустимое значение");return "'"+s.replace("'","'\"'\"'")+"'";}
 public static byte[] read(InputStream in,int limit)throws IOException{ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] b=new byte[16384];int n;while((n=in.read(b))!=-1){if(out.size()+n>limit)throw new IOException("Превышен лимит данных");out.write(b,0,n);}return out.toByteArray();}
 public static String text(InputStream in,int limit)throws IOException{return new String(read(in,limit),StandardCharsets.UTF_8);}
 public static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte v:b)s.append(String.format(Locale.ROOT,"%02x",v&255));return s.toString();}
 public static String sha(byte[] b){try{return hex(MessageDigest.getInstance("SHA-256").digest(b));}catch(Exception e){throw new IllegalStateException(e);}}
 public static String sha(File f)throws Exception{MessageDigest d=MessageDigest.getInstance("SHA-256");try(InputStream in=new FileInputStream(f)){byte[] b=new byte[32768];int n;while((n=in.read(b))!=-1)d.update(b,0,n);}return hex(d.digest());}
 public static String random(int n){byte[] b=new byte[n];new SecureRandom().nextBytes(b);return hex(b);}
 public static String safeName(String s){return s.replaceAll("[\\p{Cntrl}]","").substring(0,Math.min(s.replaceAll("[\\p{Cntrl}]","").length(),120));}
 public static boolean versionAtLeast(String version,int minor){String[] a=version.split("\\.");return a.length>=2&&Integer.parseInt(a[0])==7&&Integer.parseInt(a[1])>=minor;}
 public static String version(String value){String s=value.split(" ")[0];if(!s.matches("7\\.[0-9]{1,2}(\\.[0-9]{1,2})?"))throw new IllegalArgumentException("Нужна стабильная RouterOS 7");return s;}
 public static int compareVersions(String a,String b){String[] x=version(a).split("\\."),y=version(b).split("\\.");for(int i=0;i<3;i++){int left=i<x.length?Integer.parseInt(x[i]):0,right=i<y.length?Integer.parseInt(y[i]):0;if(left!=right)return Integer.compare(left,right);}return 0;}
 public static void sleep(long ms)throws InterruptedException{Thread.sleep(ms);}
}
