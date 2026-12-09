package com.axvpn.mobile;
import java.io.*;import java.util.*;import org.json.*;
/** Native extra-package workflow. Never changes update channel or installs RouterOS updates. */
public final class RouterPackages {
 private final RouterClient r;
 public RouterPackages(RouterClient router){r=router;}
 static JSONObject candidate(JSONArray packages,String version)throws Exception{
  JSONObject container=null;
  for(JSONObject row:RouterClient.objects(packages)){
   String scheduled=row.optString("scheduled");if(!scheduled.isEmpty())throw new IOException("У пакета "+Util.safeName(row.optString("name"))+" уже запланировано действие. Сначала завершите или отмените его в RouterOS");
   if(row.optString("name").equals("container"))container=row;
  }
  if(container==null)throw new IOException("Менеджер не предложил Container. Используйте способ NPK точной версии или проверьте Интернет роутера");
  if(!version.equals(container.optString("version")))throw new IOException("Версия Container в каталоге отличается от RouterOS. Автоматическое обновление всей ОС не выполняется; используйте NPK точной версии");
  return container;
 }
 private void noFiles()throws Exception{for(JSONObject f:RouterClient.objects(r.query("/file","name")))if(f.optString("name").toLowerCase(Locale.ROOT).endsWith(".npk"))throw new IOException("В Files уже есть NPK: перезагрузка также установит его. Сначала проверьте загруженные пакеты");}
 private boolean hasApply()throws Exception{JSONArray rows=r.readRows("[/console/inspect as-value request=completion input=\"/system/package/ \"]","completion,style",false);for(JSONObject row:RouterClient.objects(rows))if(row.optString("completion").equals("apply-changes")&&row.optString("style").equals("cmd"))return true;return false;}
 public JSONObject plan(Remote.Progress p)throws Exception{
  String version=Util.version(r.run(":put [/system/resource/get version]"));
  if(Util.compareVersions(version,"7.18")<0)throw new IOException("Штатная загрузка дополнительных пакетов доступна с RouterOS7.18. Используйте NPK точной версии");
  JSONArray packages=r.query("/system/package","name,version,disabled,available,scheduled");
  for(JSONObject row:RouterClient.objects(packages))if(row.optString("name").equals("container")&&!RouterClient.yes(row,"disabled")&&!RouterClient.yes(row,"available"))return new JSONObject().put("installed",true).put("version",version).put("summary","Container уже установлен и включён; загрузка и перезагрузка не нужны");
  noFiles();if(!hasApply())throw new IOException("В этой RouterOS нет команды apply-changes; используйте NPK способ");
  p.update("Проверка каталога пакетов RouterOS; версия ОС не меняется");r.run("/system/package/update/check-for-updates");
  JSONObject container=null;long end=System.currentTimeMillis()+30000;
  while(System.currentTimeMillis()<end){packages=r.query("/system/package","name,version,disabled,available,scheduled");for(JSONObject row:RouterClient.objects(packages))if(row.optString("name").equals("container"))container=row;if(container!=null)break;Util.sleep(1000);}
  container=candidate(packages,version);boolean available=RouterClient.yes(container,"available");
  return new JSONObject().put("installed",false).put("version",version).put("available",available).put("summary",(available?"Скачать Container ":"Включить установленный Container ")+version+" штатным менеджером пакетов. Канал обновлений и версия RouterOS не меняются. Будут выполнены enable container и apply-changes. Роутер скачает пакет и перезагрузится; Wi-Fi/связь кратко пропадут. Установка контейнерного образа — следующий отдельный шаг.");
 }
 public void apply(JSONObject plan,Remote.Progress p)throws Exception{
  if(plan.optBoolean("installed"))return;
  String actual=Util.version(r.run(":put [/system/resource/get version]"));if(!actual.equals(plan.getString("version")))throw new IOException("Версия RouterOS изменилась; получите план повторно");
  noFiles();JSONObject container=candidate(r.query("/system/package","name,version,disabled,available,scheduled"),actual);
  if(RouterClient.yes(container,"available")!=plan.getBoolean("available"))throw new IOException("Состояние каталога изменилось; получите план повторно");
  boolean enabled=false;
  try{r.run("/system/package/enable [find where name=\"container\"]");enabled=true;p.update("Применение пакета Container; роутер может перезагрузиться");r.run(":execute { :delay 3s; /system/package/apply-changes }; :put \"__AXVPN_PACKAGE_APPLY_QUEUED__\"");}
  catch(Exception e){if(enabled)try{r.run("/system/package/unschedule [find where name=\"container\"]");}catch(Exception ignored){}throw e;}
 }
}
