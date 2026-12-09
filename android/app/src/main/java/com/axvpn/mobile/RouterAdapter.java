package com.axvpn.mobile;
import java.io.IOException;
import java.util.*;
import org.json.*;
/** Read-only CLI capability discovery; no model whitelist and no trial writes. */
public final class RouterAdapter {
 public final boolean listMounts,layerDir,memoryHigh,autoRestart,perContainerTmpfs,hasName,mountComments;
 private RouterAdapter(Set<String> container,Set<String> mounts)throws Exception{require(container,"file","interface","root-dir","start-on-boot");perContainerTmpfs=container.contains("tmpfs");hasName=container.contains("name");mountComments=mounts.contains("comment");listMounts=container.contains("mountlists")&&mounts.contains("list");if(!listMounts&&!(container.contains("mounts")&&mounts.contains("name")))throw new IOException("Не найден совместимый формат постоянных mount каталогов RouterOS");layerDir=container.contains("layer-dir");memoryHigh=container.contains("memory-high");autoRestart=container.contains("auto-restart-interval");}
 static void require(Set<String> actual,String... fields)throws IOException{for(String f:fields)if(!actual.contains(f))throw new IOException("RouterOS не поддерживает необходимый параметр "+f+"; автоматическая установка остановлена до изменений");}
 static Set<String> completions(RouterClient r,String command)throws Exception{
  JSONArray rows=r.readRows("[/console/inspect as-value request=completion input="+Util.ros(command+" ")+"]","completion,style",false);Set<String> result=new HashSet<>();for(JSONObject row:RouterClient.objects(rows))if(row.optString("style").equals("arg"))result.add(row.optString("completion"));return result;
 }
 public static RouterAdapter detect(RouterClient r)throws Exception{Set<String> disk=completions(r,"/disk/add");require(disk,"type","slot","tmpfs-max-size","smb-sharing","media-sharing");require(completions(r,"/container/config/set"),"tmpdir");Set<String> container=completions(r,"/container/add"),mounts=completions(r,"/container/mounts/add");require(mounts,"src","dst");return new RouterAdapter(container,mounts);}
 static RouterAdapter fromFields(Set<String> container,Set<String> mounts)throws Exception{return new RouterAdapter(container,mounts);}
 public String mount(String name){return (listMounts?"list=":"name=")+name;}
 public String mounts(String name){return (listMounts?"mountlists=":"mounts=")+name;}
 public String optionalAdd(){return (layerDir?" layer-dir=axvpn-mobile-layers":"")+(memoryHigh?" memory-high=256M":"")+(autoRestart?" auto-restart-interval=none":"");}
 public String boot(){return "start-on-boot=yes"+(autoRestart?" auto-restart-interval=10s":"");}
 public String name(String name){return hasName?"name="+name+" ":"";}
 public String mountComment(String comment){return mountComments?" comment="+Util.ros(comment):"";}
 public String runtime(String data){return perContainerTmpfs?" tmpfs=/run:16M:0700":"";}
 public static String installationBlock(String version){if(Util.compareVersions(version,"7.12")<0||Util.compareVersions(version,"7.26")>=0)return "Эта сборка установщика рассчитана на RouterOS7.12–7.25.x";if(Util.compareVersions(version,"7.17")<0)return "Эта версия RouterOS не имеет нужного RAM-хранилища для безопасной установки. Подключение доступно; сначала выберите подготовку с обновлением ОС (требует отдельного подтверждения)";return "";}
}
