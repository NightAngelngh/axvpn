package com.axvpn.mobile;

import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class RouterClient {
 public final Remote remote;private Boolean legacyWire;
 public void useVersion(String version){legacyWire=Util.compareVersions(version,"7.13")<0;}
 private void negotiate()throws Exception{if(legacyWire==null)useVersion(Util.version(run(":put [/system/resource/get version]")));}
 public RouterClient(Remote r){remote=r;}
 public String run(String script)throws Exception{Remote.Result r=remote.exec(":do { "+script+"; :put \"__AXVPN_OK__\" } on-error={ :put \"__AXVPN_ERROR__\" }",120000,null);String output=r.text.replace("\r","");boolean ok=Arrays.asList(output.split("\n")).contains("__AXVPN_OK__");if(r.code!=0||Arrays.asList(output.split("\n")).contains("__AXVPN_ERROR__")||!ok){String reason=output.toLowerCase(Locale.ROOT);if(reason.contains("not enough permissions")||reason.contains("permission denied"))throw new IOException("RouterOS: недостаточно прав пользователя для этой команды");if(reason.contains("expected ")||reason.contains("syntax error")||reason.contains("bad command name"))throw new IOException("RouterOS: ошибка синтаксиса или команда недоступна в этой версии");throw new IOException("RouterOS не выполнила команду. Это не обязательно ошибка прав; проверьте доступность функции и конфликт ресурсов");}StringBuilder clean=new StringBuilder();for(String line:output.split("\n",-1))if(!line.equals("__AXVPN_OK__")){if(clean.length()>0)clean.append('\n');clean.append(line);}return clean.toString().trim();}
 public JSONArray query(String path,String fields)throws Exception{return query(path,fields,"");}
 static String readCommand(String path,String fields,String where){
  if(!path.matches("/[a-z0-9/-]+")||!fields.matches("[a-zA-Z0-9.,-]+"))throw new IllegalArgumentException("Недопустимый запрос");
  // CLI print has no API-style proplist parameter on the supported RouterOS.
  // Project fields on the router so passwords/file contents never cross SSH.
  StringBuilder keys=new StringBuilder();for(String key:fields.split(",")){if(keys.length()>0)keys.append(';');keys.append(Util.ros(key));}
  String print="["+path+"/print as-value"+(where.isEmpty()?"":" where "+where)+"]";
  String project=":local axvpnSafe [:toarray \"\"]; :foreach axvpnKey in={"+keys+"} do={ :if ([:typeof ($axvpnRow->$axvpnKey)] != \"nil\") do={ :set ($axvpnSafe->$axvpnKey) ($axvpnRow->$axvpnKey) } }; ";
  if(Arrays.asList("/system/resource","/system/device-mode","/system/package/update","/container/config","/ipv6/settings").contains(path))return ":local axvpnRow "+print+"; "+project+":put [:serialize to=json value=$axvpnSafe]";
  return ":local axvpnResult [:toarray \"\"]; :foreach axvpnRow in="+print+" do={ "+project+":set axvpnResult ($axvpnResult,{$axvpnSafe}) }; :put [:serialize to=json value=$axvpnResult]";
 }
 public JSONArray readRows(String expression,String fields,boolean singleton)throws Exception{if(!fields.matches("[a-zA-Z0-9.,-]+"))throw new IllegalArgumentException("Недопустимые поля");negotiate();if(legacyWire)return RouterWire.parse(run(RouterWire.command(expression,fields,singleton)),fields);StringBuilder keys=new StringBuilder();for(String key:fields.split(",")){if(keys.length()>0)keys.append(';');keys.append(Util.ros(key));}String project=":local axvpnSafe [:toarray \"\"]; :foreach axvpnKey in={"+keys+"} do={ :if ([:typeof ($axvpnRow->$axvpnKey)] != \"nil\") do={ :set ($axvpnSafe->$axvpnKey) ($axvpnRow->$axvpnKey) } }; ";String script=singleton?":local axvpnRow "+expression+"; "+project+":put [:serialize to=json value=$axvpnSafe]":":local axvpnResult [:toarray \"\"]; :foreach axvpnRow in="+expression+" do={ "+project+":set axvpnResult ($axvpnResult,{$axvpnSafe}) }; :put [:serialize to=json value=$axvpnResult]";try{Object value=new JSONTokener(run(script)).nextValue();if(value instanceof JSONArray)return (JSONArray)value;if(value instanceof JSONObject)return new JSONArray().put(value);throw new JSONException("shape");}catch(JSONException e){throw new IOException("Не удалось прочитать структурированный ответ RouterOS");}}
 public JSONArray query(String path,String fields,String where)throws Exception{if(!path.matches("/[a-z0-9/-]+"))throw new IllegalArgumentException("Недопустимый путь");return readRows("["+path+"/print as-value"+(where.isEmpty()?"":" where "+where)+"]",fields,Arrays.asList("/system/resource","/system/device-mode","/system/package/update","/container/config","/ipv6/settings").contains(path));}
 public JSONObject first(String path,String fields)throws Exception{JSONArray a=query(path,fields);if(a.length()==0)throw new IOException("RouterOS не вернула данные");return a.getJSONObject(0);}
 public void uploadText(String path,String data,Remote.Progress p)throws Exception{byte[] b=data.getBytes(StandardCharsets.UTF_8);remote.put(new ByteArrayInputStream(b),path,b.length,p);}
 public void importOwned(String path,String script,Remote.Progress p)throws Exception{if(!path.matches("axvpn-[a-zA-Z0-9_-]+\\.rsc")||!path.startsWith("axvpn-"))throw new IllegalArgumentException("Небезопасный путь");uploadText(path,script,p);try{run("/import file-name="+Util.ros(path));}finally{try{run("/file/remove [find where name="+Util.ros(path)+"]");}catch(Exception ignored){}}}
 public static List<JSONObject> objects(JSONArray array)throws JSONException{List<JSONObject> out=new ArrayList<>();for(int i=0;i<array.length();i++)out.add(array.getJSONObject(i));return out;}
 public static boolean yes(JSONObject o,String k){Object v=o.opt(k);return Boolean.TRUE.equals(v)||"yes".equals(v)||"true".equals(v);}
 public static String id(JSONObject o)throws IOException{String id=o.optString(".id");if(!id.matches("\\*[A-Za-z0-9]+"))throw new IOException("Недопустимый ID RouterOS");return id;}
}
