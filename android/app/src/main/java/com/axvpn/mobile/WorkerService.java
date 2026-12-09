package com.axvpn.mobile;

import android.app.*;
import android.content.*;
import android.os.*;
import org.json.*;
import java.util.concurrent.*;

public final class WorkerService extends Service {
 public static final class State {
  public volatile boolean busy=false,cancel=false,rebooting=false;public volatile String message="Подключитесь к Wi-Fi MikroTik",error="",host="",owner="",phase="",vpsSummary="";
  public volatile int completed=0;public volatile long revision=0;public volatile RouterClient router;public volatile RouterInfo info;public volatile WifiGateway wifi;public volatile PanelClient panel;public volatile JSONObject panelState,serverProfiles,nativeProfiles;
  public volatile SshTransport.TrustRequired trust;public volatile VpsSetup vps;public volatile JSONObject vpsPlan;
 }
 public static final State S=new State();private static final ExecutorService EXEC=Executors.newSingleThreadExecutor();private static volatile WorkerService instance;
 public interface Job {void run(Context c,Remote.Progress p)throws Exception;}
 public static synchronized void submit(Context context,String phase,Job job){if(S.busy)return;S.busy=true;S.cancel=false;S.error="";S.trust=null;S.phase=phase;S.message=phase;S.revision++;Context app=context.getApplicationContext();app.startForegroundService(new Intent(app,WorkerService.class));EXEC.execute(()->{Remote.Progress progress=new Remote.Progress(){public void update(String text){S.message=text;S.revision++;if(instance!=null)instance.notifyProgress();}public boolean canceled(){return S.cancel||Thread.currentThread().isInterrupted();}};try{job.run(app,progress);}catch(SshTransport.TrustRequired t){S.trust=t;S.error=t.getMessage();}catch(Exception e){S.error=e.getMessage()==null?"Операция не завершена":Util.safeName(e.getMessage());}finally{S.busy=false;S.completed++;S.revision++;WorkerService service=instance;if(service!=null){service.stopForeground(STOP_FOREGROUND_REMOVE);service.stopSelf();}}});}
 private Notification notification(){Intent open=new Intent(this,MainActivity.class);PendingIntent pi=PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);return new Notification.Builder(this,"work").setSmallIcon(android.R.drawable.stat_sys_upload).setContentTitle("AxVPN Мастер").setContentText(Util.safeName(S.message)).setContentIntent(pi).setOngoing(true).build();}
 private void notifyProgress(){((NotificationManager)getSystemService(NOTIFICATION_SERVICE)).notify(7,notification());}
 @Override public void onCreate(){super.onCreate();instance=this;((NotificationManager)getSystemService(NOTIFICATION_SERVICE)).createNotificationChannel(new NotificationChannel("work","Настройка VPN",NotificationManager.IMPORTANCE_LOW));}
 @Override public int onStartCommand(Intent intent,int flags,int id){startForeground(7,notification());if(!S.busy)stopSelf();return START_NOT_STICKY;}
 @Override public void onDestroy(){if(instance==this)instance=null;super.onDestroy();}
 @Override public IBinder onBind(Intent intent){return null;}
 public static void refreshPanel()throws Exception{if(S.panel!=null)S.panelState=S.panel.state();S.revision++;}
 public static void disconnect(){S.rebooting=false;if(S.router!=null)S.router.remote.close();if(S.vps!=null){S.vps.cleanup();S.vps.ssh.close();}S.router=null;S.info=null;S.panel=null;S.panelState=null;S.message="Отключено";S.revision++;}
}
