// Run independently: no sample code is executed.
#include "jsonlshape.cpp"
#include <iostream>
#include <random>
using namespace ac;
int main(){jsonlshape::Codec c;size_t checks=0;
 auto test=[&](bool cond){if(!cond)throw std::runtime_error("failed unit");++checks;};
 auto rejects=[&](auto op){try{op();return false;}catch(const std::exception&){return true;}};
 Bytes original;
 auto add=[&](const std::string& s){original.insert(original.end(),s.begin(),s.end());};
 std::mt19937 rng(713);for(int i=0;i<160;++i){
  if(i%7==0)add("bad row: trailing and quote \"\r\n");
  else if(i%5==0)add("{ \"x\" : \"\", \"x\" : \" \\u0000\\\" \", \"nest\": [2,{\"s\":\"[]\"}] }\r\n");
  else if(i%11==0){add("{\"bad raw\": \"");original.push_back(0xff);add("\"}\n");}
  else add("{\"n\": "+std::to_string(rng())+", \"s\": \"hello\"}\n");}
 add("unfinished { no final newline");
 for(size_t n=original.size()-17;n<=original.size();++n){
  ByteView slice(original.data(),n);auto enc=c.encode(slice,{});auto dec=c.decode(enc.data,{},{});test(dec.data==Bytes(slice.begin(),slice.end()));
  auto& e=enc.data;auto cut=e;cut.pop_back();test(rejects([&]{c.decode(cut,{},{});}));
  auto tail=e;tail.push_back(1);test(rejects([&]{c.decode(tail,{},{});}));
  auto crc=e;Reader r(crc);auto raw=r.varint();(void)raw;size_t pos=crc.size()-r.remaining();crc[pos]^=1;test(rejects([&]{c.decode(crc,{},{});}));
  test(rejects([&]{c.decode(e,original,{});}));
 }
 for(Bytes f:{Bytes{},Bytes(180,'q'),Bytes((2u<<20)+1,'x')})test(rejects([&]{c.encode(f,{});}));
 // Synthetic boundary/adversarial local validation of decoder limits.
 for(int i=0;i<1000;++i){Bytes x(rng()%128);for(auto& v:x)v=uint8_t(rng());test(rejects([&]{c.decode(x,{},{});}));}
 jsonlshape::Codec log(true);std::string logs;
 for(unsigned i=0;i<100;++i)logs+="2026-12-26T08:09:20Z [worker-"+std::to_string(i)+"] id=0xAF42 retry #12\r\n";
 logs+="stack trace\n orphans and partial \x01";Bytes testlog(logs.begin(),logs.end());auto packed=log.encode(testlog,{});
 test(log.decode(packed.data,{},{}).data==testlog);test(rejects([&]{log.encode(Bytes(1024,'y'),{});}));
 std::cout<<checks<<" checks passed\n";}
