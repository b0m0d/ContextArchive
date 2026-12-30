#define AC_INLINE_UNIT
#include "html_inline_codec.cpp"
#include <iostream>
using namespace ac;
void require(bool ok){if(!ok)throw std::runtime_error("unit assertion failed");}
template<class T>void rejects(T test){try{test();}catch(const ac::Error&){return;}throw std::runtime_error("expected rejection");}
int main(){try{
 htmlinline::Codec c;Bytes r{0xef,0xbb,0xbf,0xff,0},empty;
 std::string a="<A id = 'a>b' title=\"\" bare=value> &amp; </A>\r\n";
 for(unsigned i=0;i<128;++i){r.insert(r.end(),a.begin(),a.end());r.push_back(uint8_t(i));}
 a="<!--text <P>--> <SCRIPT>let s=\"<p>\";</SCRIPT><style>.x{}</style><html><P>unfinished <a q='oops";r.insert(r.end(),a.begin(),a.end());
 auto enc=c.encode(r,{});require(enc.metadata.empty()&&c.decode(enc.data,{},{}).data==r);
 auto corruption=enc.data;corruption.pop_back();rejects([&]{c.decode(corruption,{},{});});
 corruption=enc.data;corruption.back()^=1;rejects([&]{c.decode(corruption,{},{});});
 corruption=enc.data;corruption.push_back(99);rejects([&]{c.decode(corruption,{},{});});
 corruption={};put_varint(corruption,htmlinline::cap+1);rejects([&]{c.decode(corruption,{},{});});
 corruption={0};rejects([&]{c.decode(corruption,{},{});});
 corruption={12,0,0,0,0,2,128,3,'a','b','c',128,3,'d','e','f'};rejects([&]{c.decode(corruption,{},{});});
 corruption[6]=32;rejects([&]{c.decode(corruption,{},{});});
 rejects([&]{c.decode(enc.data,Bytes{1},{});});rejects([&]{c.encode(r,{{"bad","1"}});});
 rejects([&]{c.encode(Bytes(htmlinline::cap+1,'x'),{});});rejects([&]{c.encode(Bytes(256,'x'),{});});
 for(unsigned i=128;i<256;++i)r.push_back(uint8_t(i));rejects([&]{c.encode(r,{});});
 std::cout<<"PASS: 1 exact mixed HTML round trip; 12 malformed/unsupported/limit rejections\n";return 0;
 }catch(const std::exception& ex){std::cerr<<ex.what()<<"\n";return 1;}}

