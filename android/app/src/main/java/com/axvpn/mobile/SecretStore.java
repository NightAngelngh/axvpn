package com.axvpn.mobile;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyStore;
import java.util.Base64;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;

/** No plaintext credentials, backup, analytics or exported data components. */
public final class SecretStore implements SshTransport.Pins,Vault {
 private final Context context;private static final String KEY="axvpn-mobile-secrets-v1";
 public SecretStore(Context c){context=c.getApplicationContext();}
 private javax.crypto.SecretKey key()throws Exception{KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);if(!store.containsAlias(KEY)){KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");g.init(new KeyGenParameterSpec.Builder(KEY,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());g.generateKey();}return (javax.crypto.SecretKey)store.getKey(KEY,null);}
 public void put(String name,String value)throws Exception{Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key());byte[] encrypted=c.doFinal(value.getBytes(StandardCharsets.UTF_8));byte[] b=new byte[12+encrypted.length];System.arraycopy(c.getIV(),0,b,0,12);System.arraycopy(encrypted,0,b,12,encrypted.length);if(!context.getSharedPreferences("vault",0).edit().putString(name,Base64.getEncoder().encodeToString(b)).commit())throw new IllegalStateException("Не удалось сохранить защищённые данные");}
 public String read(String name)throws Exception{String text=context.getSharedPreferences("vault",0).getString(name,null);if(text==null)return null;byte[] b=Base64.getDecoder().decode(text);if(b.length<28)throw new IllegalStateException("Повреждено хранилище телефона");Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,b,0,12));return new String(c.doFinal(b,12,b.length-12),StandardCharsets.UTF_8);}
 @Override public String get(String endpoint){try{return read("host:"+endpoint);}catch(Exception e){throw new IllegalStateException("Не удалось проверить сохранённый SSH-ключ");}}
 public void trust(String endpoint,String publicKey)throws Exception{if(get(endpoint)!=null&&!get(endpoint).equals(publicKey))throw new IllegalStateException("Изменившийся ключ нельзя принять автоматически");put("host:"+endpoint,publicKey);}
}
