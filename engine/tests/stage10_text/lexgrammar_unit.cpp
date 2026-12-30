#include "lexgrammar.cpp"
#include <iostream>
using namespace ac;
int main(){lexgrammar::Codec c;std::string s;for(size_t i=0;i<250;++i)s+="\tlong_namespace::basic_record schema_name_"+std::to_string(i)+";\r\n";
 Bytes raw(s.begin(),s.end());for(size_t i=210;i<255;++i)raw[23+i]=uint8_t(i);
 size_t n=0;auto test=[&](bool x){if(!x)throw std::runtime_error("assertion");++n;};
 auto rej=[](auto f){try{f();return false;}catch(const std::exception&){return true;}};
 for(int k=0;k<25;++k){auto v=ByteView(raw).subspan(k);auto e=c.encode(v,{});test(c.decode(e.data,{},{}).data==Bytes(v.begin(),v.end()));
 auto cut=e.data;cut.resize(cut.size()-1);test(rej([&]{c.decode(cut,{},{});}));
 auto extra=e.data;extra.push_back(0);test(rej([&]{c.decode(extra,{},{});}));
 Reader r(e.data);r.varint();auto p=e.data.size()-r.remaining();e.data[p]^=1;test(rej([&]{c.decode(e.data,{},{});}));
 }test(rej([&]{c.encode(Bytes(2048,'A'),{});}));test(rej([&]{c.encode(Bytes(2u*1024u*1024u+1,' '),{});}));
 std::cout<<n<<" checks passed\n";}
