package com.axvpn.mobile;
import android.content.Context;
import android.net.*;
import java.net.*;

public final class WifiGateway {
 public final Network network;public final String gateway,phone,cidr;
 private WifiGateway(Network n,String g,String p,String c){network=n;gateway=g;phone=p;cidr=c;}
 public static WifiGateway find(Context context)throws Exception{ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);WifiGateway found=null;for(Network n:cm.getAllNetworks()){NetworkCapabilities cap=cm.getNetworkCapabilities(n);LinkProperties p=cm.getLinkProperties(n);if(cap==null||p==null||!cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)||cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;for(RouteInfo r:p.getRoutes())if(r.isDefaultRoute()&&r.getGateway() instanceof Inet4Address){for(LinkAddress a:p.getLinkAddresses())if(a.getAddress() instanceof Inet4Address){String ip=a.getAddress().getHostAddress();WifiGateway candidate=new WifiGateway(n,r.getGateway().getHostAddress(),ip,new Net4(ip+"/"+a.getPrefixLength()).cidr());if(found!=null&&!found.gateway.equals(candidate.gateway))throw new IllegalStateException("Несколько Wi-Fi сетей: выберите одну");found=candidate;}}}if(found==null)throw new IllegalStateException("Подключитесь к Wi-Fi MikroTik с IPv4 шлюзом");return found;}
}
