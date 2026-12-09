package com.axvpn.mobile;

import java.util.*;
import org.json.*;

/** Own tables/chains only. A disabled anchor is the single activation point. */
public final class RoutePlan {
 public enum Exit { MAIN, VLESS, WIREGUARD, L2TP, EXISTING }
 public final String scope,lan,containerIp,owner,ruIface,otherIface;public final Exit ru,other;public final boolean blockIPv6;
 public static final String TABLE_RU="axvpn-app-ru",TABLE_OTHER="axvpn-app-other",CHAIN="AXVPN_APP",LIST_A="AXVPN_RU_A",LIST_B="AXVPN_RU_B",WG="axvpn-app-wg",L2TP="axvpn-app-l2tp";
 public RoutePlan(String scope,String lan,String containerIp,String owner,Exit ru,Exit other,boolean block6){this(scope,lan,containerIp,owner,ru,other,block6,ru==Exit.EXISTING?WG:"",other==Exit.EXISTING?WG:"");}
 public RoutePlan(String scope,String lan,String containerIp,String owner,Exit ru,Exit other,boolean block6,String ruIface,String otherIface){Net4 n=new Net4(scope);if(n.prefix<8)throw new IllegalArgumentException("Выберите конкретную LAN подсеть");if(lan.isEmpty()||lan.length()>64||!owner.matches("[0-9a-f]{16}"))throw new IllegalArgumentException("Неверное имя или владелец");Util.ros(lan);for(String iface:new String[]{ruIface,otherIface}){if(iface.length()>64)throw new IllegalArgumentException("Длинное имя интерфейса");Util.ros(iface);}if(ru==Exit.EXISTING&&ruIface.isEmpty()||other==Exit.EXISTING&&otherIface.isEmpty())throw new IllegalArgumentException("Выберите интерфейс");if((ru==Exit.VLESS||other==Exit.VLESS))Net4.ip(containerIp);this.scope=n.cidr();this.lan=lan;this.containerIp=containerIp;this.owner=owner;this.ru=ru;this.other=other;this.ruIface=ruIface;this.otherIface=otherIface;blockIPv6=block6;}
 public String tag(){return Util.OWNER+" "+owner;}
 public String table(Exit exit,boolean isRu){return exit==Exit.MAIN?"main":isRu?TABLE_RU:TABLE_OTHER;}
 public String gateway(Exit exit,boolean isRu){switch(exit){case VLESS:return containerIp+"@main";case WIREGUARD:return WG;case L2TP:return L2TP;case EXISTING:return isRu?ruIface:otherIface;default:return "";}}
 private String add(String menu,String args){return menu+"/add "+args+" comment="+Util.ros(tag())+";\n";}
 public String build(String list,String mangleBefore,String forwardBefore,String natBefore,String ipv6Before)throws Exception{
  if(!Arrays.asList(LIST_A,LIST_B,"RU_BLOCK").contains(list))throw new IllegalArgumentException("Неверный список");StringBuilder s=new StringBuilder();
  for(boolean isRu:new boolean[]{true,false}){Exit exit=isRu?ru:other;if(exit!=Exit.MAIN){String table=isRu?TABLE_RU:TABLE_OTHER;s.append(add("/routing/table","name="+table+" fib=yes"));s.append(add("/ip/route","dst-address=0.0.0.0/0 routing-table="+table+" gateway="+Util.ros(gateway(exit,isRu))+" distance=1"));s.append(add("/ip/route","blackhole dst-address=0.0.0.0/0 routing-table="+table+" distance=254"));}}
  // Anchor is created last but remains disabled until all endpoints are checked.
  for(String prefix:Net4.RESERVED)s.append(add("/ip/firewall/mangle","chain="+CHAIN+" dst-address="+prefix+" action=return"));s.append(add("/ip/firewall/mangle","chain="+CHAIN+" dst-address-type=local action=return"));
  for(boolean isRu:new boolean[]{true,false}){String mark=isRu?"axvpn-app-ru":"axvpn-app-other";String match="dst-address-list="+(isRu?"":"!")+list;for(String proto:new String[]{"tcp","udp"})s.append(add("/ip/firewall/mangle","chain="+CHAIN+" "+match+" protocol="+proto+" connection-mark=no-mark action=mark-connection new-connection-mark="+mark+" passthrough=yes"));s.append(add("/ip/firewall/mangle","chain="+CHAIN+" connection-mark="+mark+" action=mark-routing new-routing-mark="+table(isRu?ru:other,isRu)+" passthrough=no"));
   // Both directions bypass pre-existing FastTrack, but only our marked flows.
   s.append(add("/ip/firewall/filter","chain=forward connection-mark="+mark+" action=accept "+place(forwardBefore)));
   Exit chosen=isRu?ru:other;if(chosen==Exit.EXISTING)s.append(add("/ip/firewall/mangle","chain=forward connection-mark="+mark+" protocol=tcp tcp-flags=syn action=change-mss new-mss=clamp-to-pmtu passthrough=yes"));else if(chosen!=Exit.MAIN){int mss=chosen==Exit.L2TP?1320:chosen==Exit.WIREGUARD?1340:1360;s.append(add("/ip/firewall/mangle","chain=forward connection-mark="+mark+" protocol=tcp tcp-flags=syn tcp-mss="+(mss+1)+"-65535 action=change-mss new-mss="+mss+" passthrough=yes"));}
  }
  Set<String> interfaces=new LinkedHashSet<>();for(boolean isRu:new boolean[]{true,false}){Exit e=isRu?ru:other;if(e!=Exit.MAIN&&e!=Exit.VLESS)interfaces.add(gateway(e,isRu));}for(String out:interfaces)s.append(add("/ip/firewall/nat","chain=srcnat src-address="+scope+" out-interface="+Util.ros(out)+" action=masquerade "+place(natBefore)));
  if(blockIPv6)s.append(add("/ipv6/firewall/filter","chain=forward in-interface="+Util.ros(lan)+" out-interface-list=WAN action=drop disabled=yes "+place(ipv6Before)));
  s.append(add("/ip/firewall/mangle","chain=prerouting in-interface="+Util.ros(lan)+" src-address="+scope+" dst-address-type=!local action=jump jump-target="+CHAIN+" disabled=yes "+place(mangleBefore)));
  return s.toString();
 }
 private static String place(String id){if(id==null||id.isEmpty())return "";if(!id.equals("0")&&!id.matches("\\*[A-Za-z0-9]+"))throw new IllegalArgumentException("Неверный ID правила");return "place-before="+id;}
 public String summary(){return "Источник: "+scope+" через "+lan+"\nRU_BLOCK → "+label(ru)+(ru==Exit.EXISTING?": "+ruIface:"")+"\nОстальные IPv4 TCP/UDP → "+label(other)+(other==Exit.EXISTING?": "+otherIface:"")+"\nЛокальные/служебные сети исключены. DNS самого роутера остаётся в его основной маршрутизации.\n"+(blockIPv6?"IPv6 forwarding LAN→WAN интерфейса "+lan+" будет заблокирован, включая другие его подсети.":"IPv6 не изменяется и может обходить выбранные VPN.")+"\nFastTrack исключается только для потоков этого мастера. Чужие правила и параметры существующих VPN не удаляются/не изменяются.";}
 public static String label(Exit e){switch(e){case VLESS:return "AxVPN / VLESS";case WIREGUARD:return "WireGuard приложения";case L2TP:return "L2TP без IPsec приложения";case EXISTING:return "Существующий VPN интерфейс";default:return "Основная маршрутизация RouterOS";}}
 public String remove(){String q=Util.ros(tag());return "/ip/firewall/mangle/remove [find where comment="+q+"]; /ip/firewall/filter/remove [find where comment="+q+"]; /ip/firewall/nat/remove [find where comment="+q+"]; /ipv6/firewall/filter/remove [find where comment="+q+"]; /ip/route/remove [find where comment="+q+"]; /routing/table/remove [find where comment="+q+"]";}
}
