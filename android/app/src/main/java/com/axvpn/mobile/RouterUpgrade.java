package com.axvpn.mobile;
import java.io.*;import java.util.*;import org.json.*;
/** Pinned upgrade target, preserving installed feature packages and pre7.13 Wi-Fi. */
public final class RouterUpgrade {
 public static final String TARGET="7.25.2";
 public static String target(String current){return Util.compareVersions(current,TARGET)<0?TARGET:current;}
 public static void noScheduled(JSONArray packages)throws Exception{for(JSONObject p:RouterClient.objects(packages))if(!p.optString("scheduled").isEmpty())throw new IOException("Сначала завершите или отмените запланированное действие пакета "+Util.safeName(p.optString("name")));}
 public static List<String> packages(RouterInfo info)throws Exception{
  noScheduled(info.packages);boolean upgrade=!target(info.version).equals(info.version),wave2=false;Set<String> names=new LinkedHashSet<>();
  if(upgrade){for(JSONObject p:RouterClient.objects(info.packages)){if(RouterClient.yes(p,"available"))continue;String name=p.getString("name");if(!name.matches("[a-z0-9-]+"))throw new IOException("Нестандартный пакет требует ручной проверки");if(name.equals("wifiwave2")){wave2=true;name=info.arch.equals("arm64")?"wifi-qcom":"wifi-qcom-ac";}names.add(name);}if(!names.contains("routeros"))throw new IOException("Не найден основной пакет RouterOS");
   if(Util.compareVersions(info.version,"7.13")<0&&!wave2&&!names.contains("wifi-qcom")&&!names.contains("wifi-qcom-ac")&&!names.contains("wifi-mediatek"))names.add("wireless");
  }
  if(upgrade||!info.containerPackagePresent&&!info.containerPackage)names.add("container");return new ArrayList<>(names);
 }
}
