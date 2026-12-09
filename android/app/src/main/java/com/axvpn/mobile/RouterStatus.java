package com.axvpn.mobile;
import org.json.*;
public final class RouterStatus {
 public static String text(RouterInfo info,JSONObject panel,boolean connected,boolean rebooting){
  if(info==null)return rebooting?"Роутер перезагружается — подключитесь после загрузки":"Роутер не подключён · Fetch ? · Container ?";
  String target=RouterUpgrade.target(info.version);String update=target.equals(info.version)?"Обновление ОС не требуется":"Обновление ОС → "+target;
  if(info.pendingNpkCount>0)update="NPK готовы: "+info.pendingNpkCount+" · нужен перезапуск";
  if(rebooting)update="установка / перезагрузка · ожидается проверка";
  String pkg=info.containerPackage?"установлен":info.containerPackagePresent?"установлен, выключен":"не установлен";
  String status="не установлен";
  if(!info.containerName.isEmpty()){String raw=info.containerStatus;switch(raw){case "running":status="запущен";break;case "stopped":status="остановлен";break;case "extracting":case "downloading":status="импортируется";break;case "starting":status="запускается";break;default:status="есть запись, статус не подтверждён";}}
  String health="TUN / HTTPS: не проверены";if(panel!=null)health="TUN "+(panel.optBoolean("tunnel")?"ON":"OFF")+" · HTTPS "+(panel.optJSONObject("channel")!=null&&"healthy".equals(panel.optJSONObject("channel").optString("state"))?"OK":"не подтверждён");
  String image="";java.util.regex.Matcher version=java.util.regex.Pattern.compile("axvpn:([0-9]{1,4})\\.([0-9]{1,4})\\.([0-9]{1,4})").matcher(info.containerTag);
  if(version.find()){String installed=version.group(1)+"."+version.group(2)+"."+version.group(3);image=" "+installed;int[] bundled={0,3,2};for(int n=0;n<3;n++){int value=Integer.parseInt(version.group(n+1));if(value<bundled[n]){image+=" · доступно 0.3.2";break;}if(value>bundled[n])break;}}
  String checked=info.observedAt>0?" · проверено "+new java.text.SimpleDateFormat("HH:mm",java.util.Locale.ROOT).format(new java.util.Date(info.observedAt)):"";
  return (connected?info.model:"Нет SSH · последние данные: "+info.model)+" · ОС "+info.version+"\nFetch "+(info.fetchAllowed?"ON":"OFF")+" · Container "+(info.containerAllowed?"ON":"OFF")+"\nПакет Container: "+pkg+" · AxVPN"+image+": "+status+"\n"+update+"\n"+health+checked;
 }
}
