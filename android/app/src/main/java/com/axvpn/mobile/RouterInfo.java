package com.axvpn.mobile;

import org.json.*;
import java.util.*;

public final class RouterInfo {
 public String model,version,arch,imageArch,lanInterface,lanCidr,containerName="",containerIp="",containerInterface="",wanList="WAN",containerStatus="",containerTag="";
 public int pendingNpkCount;public long observedAt,freeDisk,freeRam,totalRam;public boolean containerPackagePresent,containerPackage,containerAllowed,fetchAllowed,ipv6;
 public JSONArray packages,containers,addresses,routes,interfaces,filterRules;public JSONObject device;
 public static String imageForArchitecture(String arch){arch=arch.trim().toLowerCase(java.util.Locale.ROOT);return arch.equals("arm64")?"arm64":arch.equals("arm")?"armv5":arch.equals("x86")||arch.equals("x86_64")?"amd64":"";}
 public static RouterInfo inspect(RouterClient r,String gateway)throws Exception{
  RouterInfo x=new RouterInfo();x.observedAt=System.currentTimeMillis();JSONObject sys=r.first("/system/resource","board-name,version,architecture-name,free-hdd-space,free-memory,total-memory");x.model=sys.optString("board-name");x.version=Util.version(sys.getString("version"));x.arch=sys.getString("architecture-name");x.imageArch=imageForArchitecture(x.arch);x.freeDisk=sys.optLong("free-hdd-space");x.freeRam=sys.optLong("free-memory");x.totalRam=sys.optLong("total-memory");
  x.packages=r.query("/system/package","name,version,disabled,available,scheduled");for(JSONObject p:RouterClient.objects(x.packages))if(p.optString("name").equals("container")&&!RouterClient.yes(p,"available")){x.containerPackagePresent=true;if(!RouterClient.yes(p,"disabled"))x.containerPackage=true;}for(JSONObject file:RouterClient.objects(r.query("/file","name")))if(file.optString("name").toLowerCase(java.util.Locale.ROOT).endsWith(".npk"))x.pendingNpkCount++;
  x.device=r.first("/system/device-mode","container,fetch,flagged");if(RouterClient.yes(x.device,"flagged"))throw new IllegalStateException("RouterOS находится в flagged device-mode. Сначала проверьте устройство вручную");x.containerAllowed=RouterClient.yes(x.device,"container");x.fetchAllowed=!x.device.has("fetch")||RouterClient.yes(x.device,"fetch");
  x.interfaces=r.query("/interface","name,type,disabled");x.addresses=r.query("/ip/address","address,interface,disabled");x.routes=r.query("/ip/route","dst-address,gateway,routing-table,disabled");x.filterRules=r.query("/ip/firewall/filter","chain,action,comment,disabled");
  long gw=Net4.ip(gateway);for(JSONObject a:RouterClient.objects(x.addresses)){if(RouterClient.yes(a,"disabled"))continue;Net4 n=new Net4(a.getString("address"));if(n.ip==gw){if(x.lanInterface!=null&&!x.lanInterface.equals(a.getString("interface")))throw new IllegalStateException("Несколько интерфейсов шлюза: выберите сеть вручную");x.lanInterface=a.getString("interface");x.lanCidr=n.cidr();}}
  if(x.lanInterface==null)throw new IllegalStateException("IPv4 шлюза не найден среди адресов MikroTik");
  JSONArray lists=r.query("/interface/list","name");boolean wan=false;for(JSONObject l:RouterClient.objects(lists))if(l.optString("name").equals("WAN"))wan=true;if(!wan)x.wanList="";
  try{JSONObject s=r.first("/ipv6/settings","disable-ipv6");x.ipv6=!RouterClient.yes(s,"disable-ipv6");}catch(Exception unavailable){x.ipv6=true;}
  x.containers=x.containerPackage?r.query("/container",".id,name,tag,interface,root-dir,mountlists,mounts,tmpfs,start-on-boot,comment,status,running,stopped,image-id"):new JSONArray();
  List<JSONObject> found=new ArrayList<>();for(JSONObject c:RouterClient.objects(x.containers))if(c.optString("tag").startsWith("axvpn:")||c.optString("name").equals("axvpn-mobile")||c.optString("root-dir").equals("axvpn-mobile-root")&&c.optString("comment").startsWith(Util.OWNER))found.add(c);
  // Prefer an active-install name over explicitly stopped rollback snapshots.
  for(JSONObject c:found)if(!c.optString("name").contains("rollback")){if(!x.containerName.isEmpty())throw new IllegalStateException("Найдено несколько AxVPN: выбор контейнера требуется вручную");x.containerName=c.optString("name");if(x.containerName.isEmpty())x.containerName="AxVPN "+c.optString(".id");x.containerTag=c.optString("tag");x.containerStatus=c.optString("status");if(x.containerStatus.isEmpty()){if(RouterClient.yes(c,"running"))x.containerStatus="running";else if(RouterClient.yes(c,"stopped"))x.containerStatus="stopped";}x.containerInterface=c.getString("interface");}
  if(!x.containerName.isEmpty()){JSONArray v=r.query("/interface/veth","name,address");for(JSONObject a:RouterClient.objects(v))if(a.optString("name").equals(x.containerInterface)){String value=a.opt("address") instanceof JSONArray?a.getJSONArray("address").optString(0):a.optString("address");x.containerIp=new Net4(value).host();}if(x.containerIp.isEmpty())throw new IllegalStateException("Не удалось определить адрес veth AxVPN");}
  return x;
 }
 public String steps(JSONObject state){String health=state==null?"не проверены":state.optBoolean("tunnel")&&state.optJSONObject("channel")!=null&&"healthy".equals(state.optJSONObject("channel").optString("state"))?"подтверждены":"не подтверждены";return "Пакет Container: "+(containerPackage?"установлен":"не установлен")+"\nФункция Container: "+(containerAllowed?"разрешена":"нужно физическое подтверждение")+"\nОбраз: "+(containerName.isEmpty()?"не импортирован":"есть запись; статус "+(containerStatus.isEmpty()?"не определён":containerStatus))+"\nTUN и HTTPS: "+health;}
 public String summary(){return model+" · RouterOS "+version+" · "+arch+"\nСвободно: "+(freeDisk>>20)+" МиБ диска, "+(freeRam>>20)+" МиБ RAM\nLAN: "+lanCidr+" ("+lanInterface+")\n"+(containerName.isEmpty()?"AxVPN не найден":"Найден AxVPN: "+containerName+" · "+containerIp);}
}
