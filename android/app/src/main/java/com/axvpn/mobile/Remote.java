package com.axvpn.mobile;
import java.io.*;
public interface Remote extends AutoCloseable {
 final class Result {public final int code;public final String text;public Result(int c,String s){code=c;text=s;}}
 Result exec(String command,int timeoutMs,byte[] stdin)throws Exception;
 void put(InputStream in,String path,long size,Progress progress)throws Exception;
 default void mkdir(String path)throws Exception{throw new IOException("Создание каталога SFTP недоступно");}
 interface Progress {void update(String message);boolean canceled();}
 int forward(String host,int port)throws Exception;
 void close();
}
