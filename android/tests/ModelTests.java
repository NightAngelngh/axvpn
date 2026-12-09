package com.axvpn.mobile;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

public final class ModelTests {
 static int assertions;
 static void check(boolean b,String m){assertions++;if(!b)throw new AssertionError(m);}
 interface Call {void run()throws Exception;}
 static void rejects(Call f,String name)throws Exception{try{f.run();throw new AssertionError("accepted "+name);}catch(IllegalArgumentException|IOException expected){assertions++;}}
 static final Remote.Progress PROGRESS=new Remote.Progress(){public void update(String s){}public boolean canceled(){return false;}};
 static final class MemoryVault implements Vault {Map<String,String> values=new HashMap<>();public String read(String k){return values.get(k);}public void put(String k,String v){values.put(k,v);}}
 static class DummyRemote implements Remote {public Result exec(String c,int t,byte[] b){return new Result(0,"");}public void put(InputStream i,String p,long n,Progress x){}public int forward(String h,int p){return 0;}public void close(){}}
 static final class FakeRouter extends RouterClient {
  final List<String> operations=new ArrayList<>();boolean guard,own=true;int imports=0;boolean failStage,failRestore,partial;String staged="";
  String tag=Util.OWNER+" 1234567890abcdef";
  FakeRouter(){super(new DummyRemote());}
  @Override public JSONArray query(String path,String fields)throws Exception{return query(path,fields,"");}
  @Override public JSONArray query(String path,String fields,String where)throws Exception{
   JSONArray rows=new JSONArray();
   if(!staged.isEmpty()&&where.startsWith("comment="+Util.ros(tag))){
    if(where.contains("jump-target="))return new JSONArray().put(new JSONObject().put("disabled",true).put("action","jump").put("src-address","192.168.88.0/24").put("in-interface","bridge"));
    for(String line:staged.split("\n"))if(line.startsWith(path+"/add "))rows.put(new JSONObject());
    if(partial&&path.equals("/ip/firewall/mangle")&&rows.length()>0)rows.remove(0);return rows;
   }
   boolean exact=where.equals("comment="+Util.ros(tag)),guardOnly=where.equals("comment="+Util.ros(tag+" guard"));
   if(path.equals("/ip/firewall/filter")){if(guard&&!exact)rows.put(new JSONObject().put(".id","*G").put("comment",tag+" guard"));if(!exact&&!guardOnly)rows.put(new JSONObject().put(".id","*F").put("comment","unrelated firewall"));}
   if(path.equals("/ip/firewall/mangle")&&own&&!guardOnly)rows.put(new JSONObject().put(".id","*A").put("comment",tag).put("chain","prerouting").put("action","jump").put("jump-target",RoutePlan.CHAIN).put("src-address","192.168.88.0/24").put("in-interface","bridge").put("disabled",false));
   return rows;
  }
  @Override public String run(String script){operations.add(script);if(script.contains("/ip/firewall/filter/add")&&script.contains(" guard\""))guard=true;if(script.contains("/ip/firewall/mangle/remove")){own=false;staged="";}if(script.contains("/ip/firewall/filter/remove [find where comment="+Util.ros(tag+" guard")+"]"))guard=false;return "";}
  @Override public void importOwned(String path,String script,Remote.Progress p)throws Exception{operations.add(script);imports++;if(imports==1&&failStage||imports>1&&failRestore)throw new IOException("injected import failure");own=true;if(path.equals("axvpn-policy-stage.rsc"))staged=script;}
 }
 public static void main(String[] args)throws Exception{
  check(SshTransport.absoluteUploadPath("axvpn-test.bin").equals("/axvpn-test.bin"),"RouterOS upload bypasses failing REALPATH home lookup");check(SshTransport.absoluteUploadPath("tmp1/image.tar").equals("/tmp1/image.tar"),"RAM disk upload uses absolute path");check(SshTransport.absoluteUploadPath("/tmp/axvpn-stage/request.json").equals("/tmp/axvpn-stage/request.json"),"VPS absolute path unchanged");rejects(()->SshTransport.absoluteUploadPath("../file"),"SFTP traversal");rejects(()->SshTransport.absoluteUploadPath("bad\nfile"),"SFTP control characters");
  check(RouterInfo.imageForArchitecture("arm").equals("armv5"),"all ARM32 select compatible ARMv5 baseline");check(RouterInfo.imageForArchitecture("arm64").equals("arm64"),"ARM64 is distinct");check(RouterInfo.imageForArchitecture("mipsbe").isEmpty(),"MIPS is not ARM");
  String query=RouterClient.readCommand("/file","name,size","name=\"fixture\"");check(!query.contains("proplist="),"CLI never receives API proplist");check(query.contains("$axvpnRow->$axvpnKey")&&!query.contains("\"contents\""),"field projection runs on router");check(RouterClient.readCommand("/system/resource","version","").startsWith(":local axvpnRow "),"singleton print is a map");rejects(()->RouterClient.readCommand("/file","name;contents",""),"untrusted field selector");
  Set<String> minimum=new HashSet<>(Arrays.asList("file","interface","root-dir","name","tmpfs","start-on-boot","mounts"));RouterAdapter legacy=RouterAdapter.fromFields(minimum,new HashSet<>(Arrays.asList("name","src","dst")));check(legacy.mount("data").equals("name=data")&&legacy.mounts("data").equals("mounts=data"),"legacy mount adapter");check(!legacy.optionalAdd().contains("layer-dir")&&!legacy.boot().contains("auto-restart"),"unsupported optional arguments omitted");minimum.remove("mounts");minimum.addAll(Arrays.asList("mountlists","layer-dir","memory-high","auto-restart-interval"));RouterAdapter modern=RouterAdapter.fromFields(minimum,new HashSet<>(Arrays.asList("list","src","dst")));check(modern.mounts("data").equals("mountlists=data")&&modern.boot().contains("auto-restart-interval=10s"),"modern adapter");minimum.remove("tmpfs");check(!RouterAdapter.fromFields(minimum,new HashSet<>(Arrays.asList("list","src","dst"))).perContainerTmpfs,"missing per-container tmpfs uses host RAM mount");minimum.remove("interface");rejects(()->RouterAdapter.fromFields(minimum,new HashSet<>(Arrays.asList("list","src","dst"))),"missing critical feature blocks before writes");
  for(int minor=12;minor<=25;minor++){String v="7."+minor;check(RouterAdapter.installationBlock(v).isEmpty()==(minor>=17),"firmware install prerequisite "+v);check(RouterAdapter.installationBlock(v+".2").isEmpty()==(minor>=17),"patch firmware prerequisite "+v);}
  if(args.length>1){JSONObject realManifest=new JSONObject(new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args[1],"images.json")),StandardCharsets.UTF_8));for(String arch:new String[]{"arm","arm64"}){String selected=RouterInfo.imageForArchitecture(arch);JSONObject actual=ImageStore.selectSpec(realManifest,selected);check(actual.getString("tarSHA256").matches("[0-9a-f]{64}"),"actual bundled spec "+arch);check(java.nio.file.Files.exists(java.nio.file.Paths.get(args[1],"images",selected+".tar.gz")),"actual bundled binary "+arch);}rejects(()->ImageStore.selectSpec(realManifest,"mmips"),"no MMIPS container");}
  String unicode=" Привет 🛰 ";String escaped=unicode.replace("\\","\\\\").replace("\r","\\r").replace("\n","\\n");String line=RouterWire.MARK+"str:"+escaped.getBytes(StandardCharsets.UTF_8).length+":"+escaped+"num:3:123bool:4:truenil:0:"+RouterWire.END;JSONObject decoded=RouterWire.parse(line,"name,size,active,absent").getJSONObject(0);check(decoded.getString("name").equals(unicode),"legacy UTF8 byte length and trailing whitespace");check(decoded.getLong("size")==123&&decoded.getBoolean("active")&&!decoded.has("absent"),"legacy typed fields");check(RouterWire.parse("","name").length()==0,"legacy empty list");rejects(()->RouterWire.parse(RouterWire.MARK+"str:999:x"+RouterWire.END,"name"),"truncated legacy frame");rejects(()->RouterWire.parse(RouterWire.MARK+"array:7:array:0:"+RouterWire.END,"name"),"nested legacy frame");
  check(Util.ros("Привет").equals("\"\\D0\\9F\\D1\\80\\D0\\B8\\D0\\B2\\D0\\B5\\D1\\82\""),"RouterOS non-ASCII literal encoded as UTF8 hex bytes");
  {RouterClient marker=new RouterClient(new DummyRemote(){@Override public Result exec(String command,int timeout,byte[] input){return new Result(0,"{\"name\":\"__AXVPN_OK__\"}\n__AXVPN_OK__\n");}});check(marker.run(":put fixture").contains("\"__AXVPN_OK__\""),"ack removal preserves untrusted field values");}
  for(int minor=17;minor<=25;minor++){Set<String> ca=new HashSet<>(Arrays.asList("file","interface","root-dir","start-on-boot")),ma=new HashSet<>(Arrays.asList("src","dst"));if(minor>=21){ca.addAll(Arrays.asList("name","mountlists","layer-dir","tmpfs","memory-high"));ma.add("list");}else{ca.add("mounts");ma.add("name");}RouterAdapter a=RouterAdapter.fromFields(ca,ma);check(a.listMounts==(minor>=21),"mount syntax capability scenario "+minor);check(a.hasName==(minor>=21),"optional container name scenario "+minor);check(!a.optionalAdd().contains("privileged=yes"),"no automatic privileged escalation "+minor);}
  check(new Net4("129.101.85.0/23").cidr().equals("129.101.84.0/23"),"normalize host bits");
  for(String s:new String[]{"1.2.3.999","1.2.3.4/33","01.2.3.4","1.2.3.4\n/system/reboot"})rejects(()->new Net4(s),"IPv4");
  StringBuilder list=new StringBuilder();for(int i=0;i<12;i++)list.append("31.135.").append(i).append(".13/24\n");list.append("31.135.1.0/24\n");check(Net4.parseList(list.toString()).size()==12,"dedup CIDRs");rejects(()->Net4.parseList(list+"10.0.0.0/8"),"private CIDR");rejects(()->Net4.parseList(list+"/system reboot"),"provider script");rejects(()->Net4.parseList(list+"0.0.0.0/0"),"default CIDR");
  check(Util.ros("name\"$\\").equals("\"name\\\"\\$\\\\\""),"RouterOS quote");rejects(()->Util.ros("hello\n/system/reboot"),"control characters");check(Util.sh("a'b").equals("'a'\"'\"'b'"),"POSIX quote");
  {final List<String> commands=new ArrayList<>();RouterClient nr=new RouterClient(new DummyRemote()){
   @Override public JSONArray query(String p,String f,String w){return new JSONArray();}
   @Override public String run(String command){commands.add(command);return "";}
  };MemoryVault nv=new MemoryVault();NativeVpn nativeVpn=new NativeVpn(nr,nv,"fixture","1234567890abcdef",PROGRESS);
   nativeVpn.l2tp(new JSONObject().put("host","8.8.8.8").put("user","test-user").put("password","test-only-password").put("gateway","10.78.0.1"));String cmd=String.join("\n",commands);check(cmd.contains("use-ipsec=no ipsec-secret=\"\""),"plain L2TP explicitly disables IPsec");check(cmd.contains("add-default-route=no use-peer-dns=no"),"native VPN does not override main routing or DNS");check(nativeVpn.saved().getJSONObject("connections").has(RoutePlan.L2TP),"native profile persisted");
  }
  for(RoutePlan.Exit ru:RoutePlan.Exit.values())for(RoutePlan.Exit other:RoutePlan.Exit.values()){
   RoutePlan p=new RoutePlan("192.168.88.9/24","bridge","172.31.255.2","1234567890abcdef",ru,other,true);String script=p.build(RoutePlan.LIST_A,"*1","*2","*3","*4");
   check(script.contains("src-address=192.168.88.0/24"),"scope");check(script.contains("dst-address-list=!AXVPN_RU_A"),"complement zone");check(script.contains("dst-address=10.0.0.0/8 action=return"),"local exclusions");check(script.contains("protocol=tcp")&&script.contains("protocol=udp"),"TCP UDP");check(script.contains("jump-target=AXVPN_APP disabled=yes"),"disabled anchor");check(script.contains("out-interface-list=WAN action=drop disabled=yes"),"staged IPv6");check(!script.contains("/ip/dns/")&&!script.contains("/interface/l2tp-client")&&!script.contains("/system/reboot"),"does not mutate unrelated services");
   int nonMain=(ru==RoutePlan.Exit.MAIN?0:1)+(other==RoutePlan.Exit.MAIN?0:1);check(script.split("blackhole dst-address",-1).length-1==nonMain,"fail-closed each non-main zone");if(nonMain==2)check(script.contains("routing-table=axvpn-app-ru")&&script.contains("routing-table=axvpn-app-other"),"separate FIB tables");
   if(ru==RoutePlan.Exit.L2TP||other==RoutePlan.Exit.L2TP)check(script.contains("new-mss=1320"),"PPP MSS");check(p.remove().contains("comment=\"AxVPN Android v1 1234567890abcdef\""),"delete only exact owner");check(!p.remove().contains("remove [find]"),"never delete all");
  }
  for(boolean failStage:new boolean[]{false,true}){
   FakeRouter r=new FakeRouter();r.failStage=failStage;MemoryVault v=new MemoryVault();PolicyController c=new PolicyController(r,v,"fixture","1234567890abcdef",PROGRESS);RoutePlan p=new RoutePlan("192.168.88.0/24","bridge","","1234567890abcdef",RoutePlan.Exit.MAIN,RoutePlan.Exit.MAIN,true);RouterInfo i=new RouterInfo();i.wanList="WAN";
   try{c.apply(p,"RU_BLOCK",i,null,null);check(!failStage,"failure must propagate");}catch(IOException e){check(failStage,"unexpected apply error");}
   check(!r.guard,"guard cleared after commit or successful rollback");check(!c.recoveryPending(),"recovery record cleared");check(r.own,"own old or new policy retained");if(failStage)check(r.imports==2,"restore after injected import failure");
   String built=r.operations.stream().filter(x->x.contains("new-connection-mark")).findFirst().orElse("");check(!built.contains("place-before=*G"),"allow rules must not bypass transaction guard");
  }
  {FakeRouter partialRouter=new FakeRouter();partialRouter.partial=true;MemoryVault pv=new MemoryVault();PolicyController pc=new PolicyController(partialRouter,pv,"fixture","1234567890abcdef",PROGRESS);RouterInfo pi=new RouterInfo();pi.wanList="WAN";try{pc.apply(new RoutePlan("192.168.88.0/24","bridge","","1234567890abcdef",RoutePlan.Exit.MAIN,RoutePlan.Exit.MAIN,true),"RU_BLOCK",pi,null,null);throw new AssertionError("partial import accepted");}catch(IOException expected){check(!partialRouter.guard&&!pc.recoveryPending(),"partial import rolled back before activation");}}
  FakeRouter r=new FakeRouter();r.failStage=true;r.failRestore=true;MemoryVault v=new MemoryVault();PolicyController c=new PolicyController(r,v,"fixture","1234567890abcdef",PROGRESS);RouterInfo i=new RouterInfo();i.wanList="WAN";try{c.apply(new RoutePlan("192.168.88.0/24","bridge","","1234567890abcdef",RoutePlan.Exit.MAIN,RoutePlan.Exit.MAIN,false),"RU_BLOCK",i,null,null);throw new AssertionError("rollback failure ignored");}catch(IOException expected){check(r.guard&&c.recoveryPending(),"failed rollback stays blocked and recoverable");}
  if(args.length>0){String tar=args[0];final long[] bytes={0};try(InputStream in=new FileInputStream(tar)){ImageStore.extract(in,"layer.tar",layer->ImageStore.extract(layer,"bin/xray",binary->{byte[] b=new byte[32768];int n;while((n=binary.read(b))!=-1)bytes[0]+=n;}));}check(bytes[0]>20*1024*1024,"nested TAR bounded extraction");}
  PreparationTests.run(args.length>2?args[2]:"",args.length>1?args[1]:"");
  System.out.println("PASS ModelTests: "+assertions+" assertions; all25 exit pairs, input validation, guard ordering, rollback/failed rollback, nested image extraction");
 }
}
