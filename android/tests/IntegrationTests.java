package com.axvpn.mobile;
import org.json.*;
import java.net.*;
import java.io.*;
import javax.net.SocketFactory;

public final class IntegrationTests {
 static JSONObject stats()throws Exception{try(InputStream in=new URL("http://127.0.0.1:2223/stats").openStream()){return new JSONObject(Util.text(in,4096));}}
 static void check(boolean b,String s){if(!b)throw new AssertionError(s);}
 public static void main(String[] args)throws Exception{
  long initial=stats().getLong("auth");String pinned="";
  try{new SshTransport("127.0.0.1",2222,"admin","test-only",SocketFactory.getDefault(),e->null);throw new AssertionError("unknown key accepted");}catch(SshTransport.TrustRequired expected){check(!expected.changed,"new pin");pinned=expected.key;}
  check(stats().getLong("auth")==initial,"password sent before host-key trust");final String pin=pinned;
  try(Remote ssh=new SshTransport("127.0.0.1",2222,"admin","test-only",SocketFactory.getDefault(),e->pin)){
   RouterClient r=new RouterClient(ssh);RouterInfo info=RouterInfo.inspect(r,"127.0.0.1");check(info.model.equals("hAP ax2 fixture")&&info.imageArch.equals("arm64"),"structured model/arch");check(info.containerAllowed&&info.fetchAllowed&&info.containerPackage,"capabilities");check(stats().getLong("writes")==0,"inspection changed router");
   PanelClient p=new PanelClient(ssh,"127.0.0.1");p.login("test-panel");ModelTests.MemoryVault v=new ModelTests.MemoryVault();JSONObject server=new JSONObject().put("host","203.0.113.100").put("vless",new JSONArray().put("vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls#fixture"));
   p.importServer(v,"fixture-router",server,ModelTests.PROGRESS,true);JSONObject state=p.state();check(state.getJSONArray("sources").length()==1,"automatic import");check(state.optJSONObject("active")!=null,"clean first profile selected after switch");p.ensureVPN();p.importServer(v,"fixture-router",server,ModelTests.PROGRESS,true);check(p.state().getJSONArray("sources").length()==1,"idempotent VPS reimport");
  }
  long count=stats().getLong("auth");try{new SshTransport("127.0.0.1",2222,"admin","test-only",SocketFactory.getDefault(),e->java.util.Base64.getEncoder().encodeToString(new byte[32]));throw new AssertionError("changed key accepted");}catch(SshTransport.TrustRequired expected){check(expected.changed,"changed pin");}check(stats().getLong("auth")==count,"password sent to changed host key");
  System.out.println("PASS IntegrationTests: real SSH host-key-before-password, changed-key block, RouterOS JSON read-only contract, encrypted SSH port-forward panel login/CSRF/import/selection/idempotence");
 }
}
