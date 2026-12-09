package com.axvpn.mobile;

import java.util.*;

public final class Net4 {
 public final long ip,network,mask;public final int prefix;
 public Net4(String value){String[] a=value.split("/",-1);if(a.length>2)throw new IllegalArgumentException("Неверная IPv4 сеть");ip=ip(a[0]);prefix=a.length==2?Integer.parseInt(a[1]):32;if(prefix<0||prefix>32)throw new IllegalArgumentException("Неверная маска");mask=prefix==0?0:(0xffffffffL<<(32-prefix))&0xffffffffL;network=ip&mask;}
 public static long ip(String s){String[] a=s.split("\\.",-1);if(a.length!=4)throw new IllegalArgumentException("Нужен IPv4 адрес");long n=0;for(String p:a){if(!p.matches("0|[1-9][0-9]{0,2}"))throw new IllegalArgumentException("Неверный IPv4");int v=Integer.parseInt(p);if(v>255)throw new IllegalArgumentException("Неверный IPv4");n=(n<<8)|v;}return n;}
 public static String text(long n){return ((n>>>24)&255)+"."+((n>>>16)&255)+"."+((n>>>8)&255)+"."+(n&255);}
 public String cidr(){return text(network)+"/"+prefix;}
 public String host(){return text(ip);}
 public boolean contains(long address){return (address&mask)==network;}
 public boolean overlaps(Net4 other){return contains(other.network)||other.contains(network);}
 public static boolean publicIp(long ip){for(String p:RESERVED)if(new Net4(p).contains(ip))return false;return true;}
 public static final String[] RESERVED={"0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4"};
 public static List<String> parseList(String text){if(text.length()>4*1024*1024)throw new IllegalArgumentException("Лимит RU_BLOCK 4 МиБ");TreeSet<String> out=new TreeSet<>();int lines=0;for(String l:text.split("\\r?\\n")){l=l.trim();if(l.isEmpty()||l.startsWith("#"))continue;if(++lines>50000)throw new IllegalArgumentException("Лимит 50000 сетей");if(!l.matches("[0-9.]+(/[0-9]{1,2})?"))throw new IllegalArgumentException("Вместо CIDR получен скрипт или некорректный список");Net4 n=new Net4(l);if(n.prefix==0||!publicIp(n.network)||!publicIp(n.network|(~n.mask&0xffffffffL)))throw new IllegalArgumentException("В RU_BLOCK есть служебная сеть");for(String p:RESERVED)if(n.overlaps(new Net4(p)))throw new IllegalArgumentException("RU_BLOCK пересекает служебную сеть");out.add(n.cidr());}if(out.size()<10)throw new IllegalArgumentException("Список подозрительно мал");return new ArrayList<>(out);}
}
