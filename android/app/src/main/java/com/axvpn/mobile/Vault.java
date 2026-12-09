package com.axvpn.mobile;
public interface Vault {String read(String key)throws Exception;void put(String key,String value)throws Exception;}
