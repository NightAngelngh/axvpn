package com.axvpn.mobile;
import android.app.Activity;
import android.os.Bundle;
import android.net.http.SslError;
import android.net.http.SslCertificate;
import android.webkit.*;
import android.view.WindowManager;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.io.ByteArrayInputStream;
import java.net.URI;

/** Internal screen: HTTPS leaf certificate is pinned to metadata received over SSH. */
public final class ServerPanelActivity extends Activity {
 private WebView web;
 @Override public void onCreate(Bundle state){super.onCreate(state);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);final String url=getIntent().getStringExtra("url"),pin=getIntent().getStringExtra("pin");
  try{URI u=new URI(url);if(!"https".equals(u.getScheme())||!"127.0.0.1".equals(u.getHost())||u.getPort()<1||pin==null||!pin.matches("[0-9a-f]{64}"))throw new Exception();}catch(Exception e){finish();return;}
  web=new WebView(this);setContentView(web);WebSettings settings=web.getSettings();settings.setJavaScriptEnabled(true);settings.setAllowFileAccess(false);settings.setAllowContentAccess(false);settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);settings.setSaveFormData(false);CookieManager.getInstance().setAcceptThirdPartyCookies(web,false);
  web.setWebViewClient(new WebViewClient(){
   private boolean allowed(String target){try{URI a=new URI(url),b=new URI(target);return a.getScheme().equals(b.getScheme())&&a.getHost().equals(b.getHost())&&a.getPort()==b.getPort();}catch(Exception e){return false;}}
   @Override public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest r){return !allowed(r.getUrl().toString());}
   @Override public WebResourceResponse shouldInterceptRequest(WebView view,WebResourceRequest r){return allowed(r.getUrl().toString())?null:new WebResourceResponse("text/plain","UTF-8",new ByteArrayInputStream(new byte[0]));}
   @Override public void onReceivedSslError(WebView view,SslErrorHandler handler,SslError error){
    try{if(!allowed(error.getUrl()))throw new Exception();for(int i=0;i<SslError.SSL_MAX_ERROR;i++)if(i!=SslError.SSL_UNTRUSTED&&error.hasError(i))throw new Exception();byte[] der=SslCertificate.saveState(error.getCertificate()).getByteArray("x509-certificate");X509Certificate cert=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));cert.checkValidity();StringBuilder hex=new StringBuilder();for(byte b:MessageDigest.getInstance("SHA-256").digest(der))hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));if(!pin.equals(hex.toString()))throw new Exception();handler.proceed();}catch(Exception e){handler.cancel();}
   }
  });web.loadUrl(url);
 }
 @Override protected void onDestroy(){if(web!=null){web.loadUrl("about:blank");web.clearHistory();web.clearCache(true);web.destroy();}super.onDestroy();}
}
