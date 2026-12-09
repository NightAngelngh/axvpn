package com.axvpn.mobile;

import com.jcraft.jsch.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import javax.net.SocketFactory;

public final class SshTransport implements Remote {
 public interface Pins {String get(String endpoint);}
 public static final class TrustRequired extends Exception {public final String endpoint,key,fingerprint;public final boolean changed;TrustRequired(String e,String k,boolean c){super(c?"SSH-ключ изменился. Соединение заблокировано":"Подтвердите SSH-ключ устройства");endpoint=e;key=k;changed=c;fingerprint="SHA256:"+Base64.getEncoder().withoutPadding().encodeToString(digest(Base64.getDecoder().decode(k)));}static byte[] digest(byte[] b){try{return MessageDigest.getInstance("SHA-256").digest(b);}catch(Exception e){throw new IllegalStateException(e);}}}
 private final Session session;
 public SshTransport(String host,int port,String user,String password,SocketFactory sockets,Pins pins)throws Exception{
  Net4.ip(host);if(port<1||port>65535||user.isEmpty()||user.length()>128)throw new IllegalArgumentException("Проверьте SSH адрес, порт и логин");
  final String endpoint=host+":"+port,pinned=pins.get(endpoint);final String[] observed={null};
  JSch j=new JSch();j.setHostKeyRepository(new HostKeyRepository(){public int check(String h,byte[] key){observed[0]=Base64.getEncoder().encodeToString(key);return pinned==null?NOT_INCLUDED:MessageDigest.isEqual(Base64.getDecoder().decode(pinned),key)?OK:CHANGED;}public void add(HostKey k,UserInfo u){}public void remove(String h,String t){}public void remove(String h,String t,byte[] k){}public String getKnownHostsRepositoryID(){return "Android Keystore pins";}public HostKey[] getHostKey(){return new HostKey[0];}public HostKey[] getHostKey(String h,String t){return new HostKey[0];}});
  Session s=j.getSession(user,host,port);s.setPassword(password);s.setConfig("StrictHostKeyChecking","yes");s.setConfig("PreferredAuthentications","password,keyboard-interactive");s.setConfig("NumberOfPasswordPrompts","1");s.setTimeout(30000);s.setServerAliveInterval(10000);s.setServerAliveCountMax(3);
  s.setUserInfo(new UserInfo(){public String getPassphrase(){return null;}public String getPassword(){return password;}public boolean promptPassword(String m){return true;}public boolean promptPassphrase(String m){return false;}public boolean promptYesNo(String m){return false;}public void showMessage(String m){}});
  s.setSocketFactory(new com.jcraft.jsch.SocketFactory(){public Socket createSocket(String h,int p)throws IOException{Socket socket=sockets.createSocket();socket.connect(new InetSocketAddress(h,p),15000);return socket;}public InputStream getInputStream(Socket s)throws IOException{return s.getInputStream();}public OutputStream getOutputStream(Socket s)throws IOException{return s.getOutputStream();}});
  try{s.connect(20000);}catch(Exception e){s.disconnect();if(observed[0]!=null&&(pinned==null||!pinned.equals(observed[0])))throw new TrustRequired(endpoint,observed[0],pinned!=null);throw new IOException("SSH: проверьте доступность, логин/пароль и разрешения пользователя");}session=s;
 }
 @Override public synchronized Result exec(String command,int timeoutMs,byte[] stdin)throws Exception{
  ChannelExec c=(ChannelExec)session.openChannel("exec");c.setCommand(command);c.setPty(false);ByteArrayOutputStream err=new ByteArrayOutputStream();c.setErrStream(new OutputStream(){public void write(int b)throws IOException{if(err.size()>65536)throw new IOException("Лимит диагностики");err.write(b);}});
  c.setInputStream(stdin==null?null:new ByteArrayInputStream(stdin));InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream();long until=System.nanoTime()+timeoutMs*1000000L;
  try{c.connect(15000);byte[] b=new byte[16384];while(true){while(in.available()>0){int n=in.read(b);if(n<0)break;if(out.size()+n>4*1024*1024)throw new IOException("Ответ SSH превышает лимит");out.write(b,0,n);}if(c.isClosed()&&in.available()==0)break;if(System.nanoTime()>until||Thread.currentThread().isInterrupted())throw new IOException("SSH: операция прервана или превышен тайм-аут");Thread.sleep(30);}String text=out.toString("UTF-8");if(c.getExitStatus()!=0&&err.size()>0)text+="\n"+err.toString("UTF-8");return new Result(c.getExitStatus(),text);}finally{c.disconnect();}
 }
 @Override public synchronized void put(InputStream in,String path,long size,Progress progress)throws Exception{
  ChannelSftp s=(ChannelSftp)session.openChannel("sftp");try{s.connect(15000);s.put(in,absoluteUploadPath(path),new SftpProgressMonitor(){long done=0,last=0;public void init(int op,String src,String dst,long max){}public boolean count(long n){done+=n;if(progress.canceled())return false;long now=System.nanoTime();if(now-last>500000000L){progress.update("Передача: "+(size>0?Math.min(100,done*100/size):0)+"%");last=now;}return true;}public void end(){}},ChannelSftp.OVERWRITE);}catch(SftpException e){throw new IOException(e.id==3?"SFTP: у пользователя нет прав на запись файла":"SFTP: передача файла не завершена (код "+e.id+"). Проверьте доступность хранилища и свободное место");}finally{s.disconnect();}
 }
 static String absoluteUploadPath(String path)throws IOException{if(path==null||path.isEmpty()||path.length()>4096)throw new IOException("Недопустимый путь SFTP");for(char c:path.toCharArray())if(c<32||c==127)throw new IOException("Недопустимый путь SFTP");for(String part:path.split("/"))if(part.equals(".")||part.equals(".."))throw new IOException("Недопустимый путь SFTP");return path.startsWith("/")?path:"/"+path;}
 @Override public synchronized void mkdir(String path)throws Exception{ChannelSftp s=(ChannelSftp)session.openChannel("sftp");try{s.connect(15000);s.mkdir(absoluteUploadPath(path));}catch(SftpException e){throw new IOException("SFTP: не удалось создать постоянный каталог (код "+e.id+")");}finally{s.disconnect();}}
 @Override public int forward(String host,int port)throws Exception{Net4.ip(host);return session.setPortForwardingL("127.0.0.1",0,host,port);}
 @Override public void close(){session.disconnect();}
}
