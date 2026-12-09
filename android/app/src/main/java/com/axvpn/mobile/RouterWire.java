package com.axvpn.mobile;
import java.io.*;import java.nio.charset.StandardCharsets;import org.json.*;
/** Bounded length framing for RouterOS7.12, where :serialize does not exist. */
final class RouterWire {
 static final String MARK="__AXVPN_V1__",END="__AXVPN_END__";
 static String command(String expression,String fields,boolean singleton){
  StringBuilder keys=new StringBuilder();for(String field:fields.split(",")){if(keys.length()>0)keys.append(';');keys.append(Util.ros(field));}
  // Scalar payload escapes CR/LF/backslash so SSH line endings cannot corrupt framing.
  String scalar=":local axvpnScalar do={ :local kind [:typeof $value]; :local raw [:tostr $value]; :local escaped \"\"; :if ([:len $raw]>0) do={ :for idx from=0 to=([:len $raw]-1) do={ :local c [:pick $raw $idx ($idx+1)]; :if ($c=\"\\\\\") do={ :set escaped ($escaped . \"\\\\\\\\\") } else={ :if ($c=\"\\r\") do={ :set escaped ($escaped . \"\\\\r\") } else={ :if ($c=\"\\n\") do={ :set escaped ($escaped . \"\\\\n\") } else={ :set escaped ($escaped . $c) } } } } }; :return ($kind . \":\" . [:len $escaped] . \":\" . $escaped) }; ";
  String row=":local axvpnLine \"\"; :foreach axvpnKey in={"+keys+"} do={ :local axvpnValue ($axvpnRow->$axvpnKey); :local axvpnField \"\"; :if ([:typeof $axvpnValue]=\"array\") do={ :local axvpnItems \"\"; :foreach axvpnItem in=$axvpnValue do={ :if ([:typeof $axvpnItem]=\"array\") do={ :error \"Nested wire field unsupported\" }; :set axvpnItems ($axvpnItems . [$axvpnScalar value=$axvpnItem]) }; :set axvpnField (\"array:\" . [:len $axvpnItems] . \":\" . $axvpnItems) } else={ :set axvpnField [$axvpnScalar value=$axvpnValue] }; :set axvpnLine ($axvpnLine . $axvpnField) }; :put (\""+MARK+"\" . $axvpnLine . \""+END+"\"); ";
  return scalar+(singleton?":local axvpnRow "+expression+"; "+row:":foreach axvpnRow in="+expression+" do={ "+row+" }");
 }
 static JSONArray parse(String text,String fields)throws Exception{
  JSONArray rows=new JSONArray();String[] keys=fields.split(",");
  for(String line:text.split("\n",-1)){if(line.endsWith("\r"))line=line.substring(0,line.length()-1);if(line.isEmpty())continue;if(!line.startsWith(MARK)||!line.endsWith(END))throw new IOException("Неверный формат ответа RouterOS7.12");Cursor c=new Cursor(line.substring(MARK.length(),line.length()-END.length()).getBytes(StandardCharsets.UTF_8));JSONObject row=new JSONObject();for(String key:keys){Object value=c.value();if(value!=JSONObject.NULL)row.put(key,value);}if(c.pos!=c.bytes.length)throw new IOException("Лишние данные строки RouterOS");rows.put(row);if(rows.length()>50000)throw new IOException("Слишком много записей RouterOS");}return rows;
 }
 static final class Cursor {
  final byte[] bytes;int pos;Cursor(byte[] bytes){this.bytes=bytes;}
  String token()throws IOException{int start=pos;while(pos<bytes.length&&bytes[pos]!=':'){if(pos-start>32)throw new IOException("Длинный заголовок RouterOS");pos++;}if(pos==bytes.length)throw new EOFException();return new String(bytes,start,pos++-start,StandardCharsets.US_ASCII);}
  Object value()throws Exception{return value(true);}
  Object value(boolean arrayAllowed)throws Exception{String kind=token(),number=token();if(!number.matches("[0-9]{1,7}"))throw new IOException("Неверная длина RouterOS");int n=Integer.parseInt(number);if(n>4*1024*1024||n>bytes.length-pos)throw new EOFException();byte[] data=java.util.Arrays.copyOfRange(bytes,pos,pos+n);pos+=n;if(kind.equals("array")){if(!arrayAllowed)throw new IOException("Вложенный массив RouterOS");Cursor nested=new Cursor(data);JSONArray result=new JSONArray();while(nested.pos<data.length){Object item=nested.value(false);if(item instanceof JSONArray)throw new IOException("Вложенный массив RouterOS");result.put(item);}return result;}
   String raw=new String(data,StandardCharsets.UTF_8);StringBuilder out=new StringBuilder();for(int i=0;i<raw.length();i++){char ch=raw.charAt(i);if(ch=='\\'){if(++i==raw.length())throw new IOException("Обрезанная escape последовательность");char next=raw.charAt(i);if(next=='\\')out.append('\\');else if(next=='r')out.append('\r');else if(next=='n')out.append('\n');else throw new IOException("Неизвестная escape последовательность");}else out.append(ch);}String value=out.toString();if(kind.equals("nil")||kind.equals("nothing"))return JSONObject.NULL;if(kind.equals("num"))return Long.parseLong(value);if(kind.equals("bool")){if(!value.equals("true")&&!value.equals("false"))throw new IOException("Неверное логическое значение");return value.equals("true");}return value;
  }
 }
}
