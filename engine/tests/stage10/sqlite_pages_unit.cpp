#include "../../src/codecs/sqlite_page_ports.hpp"
#include <iostream>
using namespace ac;static void req(bool x){if(!x)throw std::runtime_error("sqlite unit");}
template<class F>static void bad(F op){bool t=false;try{op();}catch(const ac::Error&){t=true;}req(t);}
int main(){try{for(unsigned size:{512u,1024u,4096u,65536u}){Bytes b(size*3);for(size_t i=0;i<b.size();++i)b[i]=uint8_t(i*13);
 const char mag[]="SQLite format 3";std::copy(mag,mag+16,b.begin());b[16]=size==65536?0:uint8_t(size>>8);b[17]=size==65536?1:0;b[18]=1;b[19]=2;b[20]=0;b[21]=64;b[22]=32;b[23]=32;
 size_t i=100;b[i]=13;b[i+1]=b[i+2]=0;b[i+3]=0;b[i+4]=2;unsigned s=size-100;b[i+5]=uint8_t(s>>8);b[i+6]=uint8_t(s);b[i+7]=0;
 b[i+8]=uint8_t(s>>8);b[i+9]=uint8_t(s);b[i+10]=uint8_t((s+3)>>8);b[i+11]=uint8_t(s+3);
 b[size]=0x7f;b[size*2]=4;
 auto p=sqlpages::split(b,6);req(sqlpages::restore(p)==b);for(unsigned k=0;k<6;++k){auto x=p;x[k].push_back(0);bad([&]{sqlpages::restore(x);});}
 bad([&]{sqlpages::split(ByteView(b).first(b.size()-1),6);});auto x=b;x[0]=99;bad([&]{sqlpages::split(x,6);});}
 std::cout<<"PASS SQLite 512/1024/4096/65536, nonzero slack, opaque pages, mixed cells, corrupt/truncated lanes\n";
}catch(const std::exception&e){std::cerr<<e.what()<<"\n";return 1;}}
