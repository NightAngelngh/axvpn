package com.axvpn.mobile;

import org.json.*;
import java.io.*;

public final class NativeVpn {
 private final RouterClient r;private final Vault vault;private final String endpoint,tag;private final Remote.Progress p;
 public NativeVpn(RouterClient r,Vault s,String ep,String owner,Remote.Progress progress){this.r=r;vault=s;endpoint=ep;tag=Util.OWNER+" "+owner+" native";p=progress;}
 private void remember(JSONObject old,String name,String type,JSONObject data)throws Exception{JSONObject connections=old.optJSONObject("connections");if(connections==null)connections=new JSONObject();connections.put(name,new JSONObject().put("type",type).put("profile",data));old.put("connections",connections);vault.put(key(),old.toString());}
 private String key(){return "native:"+endpoint;}
 public JSONObject saved()throws Exception{String s=vault.read(key());return s==null||s.isEmpty()?new JSONObject():new JSONObject(s);}
 private static String wgKey(JSONObject data,String field)throws Exception{String value=data.getString(field);if(!value.matches("[A-Za-z0-9+/]{43}="))throw new IOException("Неверный ключ WireGuard");return Util.ros(value);}
 public void wireguard(JSONObject data)throws Exception{wireguard(data,RoutePlan.WG);}
 public void wireguard(JSONObject data,String name)throws Exception{
  if(!name.equals(RoutePlan.WG)&&!name.matches("axvpn-app-wg-(?:[2-9]|10)"))throw new IOException("Неверное имя WireGuard");
  String host=new Net4(data.getString("host")).host(),addr=new Net4(data.getString("address")).host()+"/32";if(!Net4.publicIp(Net4.ip(host)))throw new IOException("Нужен публичный VPS IPv4");int port=data.getInt("port");if(port<1||port>65535)throw new IOException("Неверный порт");
  for(JSONObject a:RouterClient.objects(r.query("/ip/address","address,interface")))if(!a.optString("interface").equals(name)&&new Net4(addr).overlaps(new Net4(a.getString("address"))))throw new IOException("Подсеть WireGuard пересекается с сетью MikroTik; автоматическая настройка остановлена");
  JSONArray found=r.query("/interface/wireguard","name,comment","name="+name);for(JSONObject f:RouterClient.objects(found))if(!tag.equals(f.optString("comment")))throw new IOException("Интерфейс WireGuard занят другой настройкой");JSONObject old=saved();
  int listen=49152;java.util.Set<Integer> used=new java.util.HashSet<>();for(JSONObject wg:RouterClient.objects(r.query("/interface/wireguard","name,listen-port")))if(!name.equals(wg.optString("name")))used.add(wg.optInt("listen-port"));while(used.contains(listen)&&listen<65535)listen++;if(used.contains(listen))throw new IOException("Нет свободного локального порта WireGuard");try{String q=Util.ros(tag);if(found.length()==0)r.run("/interface/wireguard/add name="+name+" listen-port="+listen+" private-key="+wgKey(data,"privateKey")+" mtu=1380 disabled=yes comment="+q);else r.run("/interface/wireguard/disable [find where name="+name+"]; /interface/wireguard/peers/remove [find where interface="+name+" and comment="+q+"]; /ip/address/remove [find where interface="+name+" and comment="+q+"]; /interface/wireguard/set [find where name="+name+"] private-key="+wgKey(data,"privateKey"));
   r.run("/ip/address/add address="+addr+" interface="+name+" comment="+q+"; /interface/wireguard/peers/add interface="+name+" public-key="+wgKey(data,"publicKey")+" preshared-key="+wgKey(data,"presharedKey")+" endpoint-address="+host+" endpoint-port="+port+" allowed-address=0.0.0.0/0 persistent-keepalive=25s comment="+q+"; /interface/wireguard/enable [find where name="+name+"]");if(name.equals(RoutePlan.WG))old.put("wireguard",data);remember(old,name,"wireguard",data);p.update("WireGuard создан без общего default route. Выберите его в двух направлениях RU_BLOCK");
  }catch(Exception e){try{r.run("/interface/wireguard/disable [find where name="+name+" and comment="+Util.ros(tag)+"]");}catch(Exception ignored){}throw new IOException("WireGuard не настроен полностью и оставлен отключённым; чужие интерфейсы не менялись");}
 }
 public void l2tp(JSONObject data)throws Exception{l2tp(data,RoutePlan.L2TP);}
 public void l2tp(JSONObject data,String name)throws Exception{
  if(!name.equals(RoutePlan.L2TP)&&!name.matches("axvpn-l2tp-(?:[2-9]|10)"))throw new IOException("Неверное имя L2TP");
  String host=new Net4(data.getString("host")).host();if(!Net4.publicIp(Net4.ip(host)))throw new IOException("Нужен публичный VPS IPv4");for(String k:new String[]{"user","password"})if(data.getString(k).length()<4||data.getString(k).length()>256)throw new IOException("Неверные данные L2TP без IPsec");
  Net4 pool=new Net4(data.getString("gateway")+"/24");for(JSONObject a:RouterClient.objects(r.query("/ip/address","address,interface")))if(!a.optString("interface").equals(name)&&pool.overlaps(new Net4(a.getString("address"))))throw new IOException("Подсеть L2TP пересекается с сетью MikroTik; выберите другую подсеть VPS");
  JSONArray found=r.query("/interface/l2tp-client","name,comment","name="+name);for(JSONObject f:RouterClient.objects(found))if(!tag.equals(f.optString("comment")))throw new IOException("L2TP интерфейс занят другой настройкой");
  try{String args="connect-to="+host+" user="+Util.ros(data.getString("user"))+" password="+Util.ros(data.getString("password"))+" use-ipsec=no ipsec-secret=\"\" allow=mschap2 add-default-route=no use-peer-dns=no max-mtu=1360 max-mru=1360 disabled=no comment="+Util.ros(tag);if(found.length()==0)r.run("/interface/l2tp-client/add name="+name+" "+args);else r.run("/interface/l2tp-client/disable [find where name="+name+"]; /interface/l2tp-client/set [find where name="+name+"] "+args);JSONObject old=saved();if(name.equals(RoutePlan.L2TP))old.put("l2tp",data);remember(old,name,"l2tp",data);p.update("L2TP без IPsec создан без общего default route и изменения DNS");}catch(Exception e){try{r.run("/interface/l2tp-client/disable [find where name="+name+" and comment="+Util.ros(tag)+"]");}catch(Exception ignored){}throw new IOException("L2TP без IPsec не настроен полностью и оставлен отключённым");}
 }
}
