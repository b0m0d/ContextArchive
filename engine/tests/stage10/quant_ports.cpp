#include "../../src/codecs/tflite_quant_ports.hpp"
#include "../../src/codecs/tensor_stream_ports.hpp"
#include <iostream>
using namespace ac;
static void req(bool b){if(!b)throw std::runtime_error("quant ports unit");}
static void le(Bytes& b,size_t p,size_t v,size_t w){for(size_t i=0;i<w;++i)b.at(p+i)=uint8_t(v>>(8*i));}
static void tab(Bytes& b,size_t t,std::vector<unsigned> fields,unsigned object){size_t v=t-24;le(b,v,4+2*fields.size(),2);le(b,v+2,object,2);le(b,t,24,4);for(size_t k=0;k<fields.size();++k)le(b,v+4+2*k,fields[k],2);}
static Bytes synth(){Bytes b(483);le(b,0,48,4);b[4]='T';b[5]='F';b[6]='L';b[7]='3';tab(b,48,{0,0,4,0,8},12);
 le(b,52,76-52,4);le(b,76,1,4);le(b,80,124-80,4);tab(b,124,{4},8);le(b,128,140-128,4);le(b,140,1,4);le(b,144,176-144,4);tab(b,176,{0,4,8},12);b[180]=9;le(b,184,1,4);
 le(b,56,212-56,4);le(b,212,2,4);le(b,216,252-216,4);le(b,220,300-220,4);tab(b,252,{},4);tab(b,300,{4},8);le(b,304,324-304,4);le(b,324,149,4);for(size_t i=0;i<149;++i)b[328+i]=uint8_t(i*37);return b;}
template<class F>static void reject(F f){bool bad=false;try{f();}catch(const ac::Error&){bad=true;}req(bad);}
int main(){try{
 for(unsigned p=0;p<256;++p)for(unsigned v=0;v<256;++v)req(uint8_t(tflquant::unfold(tflquant::fold(v-p))+p)==v);
 auto b=synth();auto views=tflquant::split(b,4);req(tflquant::restore(views)==b);req(views[2].size()==75);
 for(unsigned k=0;k<4;++k){auto a=views;a[k].push_back(0);reject([&]{tflquant::restore(a);});}
 for(size_t i:{0u,52u,56u,80u,128u,144u,184u,216u,220u,304u,324u}){auto a=b;le(a,i,0xffffffffu,4);reject([&]{tflquant::locate(a);});}
 auto a=b;a[180]=18;reject([&]{tflquant::locate(a);});auto v=views;v[2].back()|=128;reject([&]{tflquant::restore(v);});
 std::string h=R"({"u":{"dtype":"I8","shape":[7],"data_offsets":[0,7]},"f":{"dtype":"BF16","shape":[8],"data_offsets":[7,23]},"x":{"dtype":"F32","shape":[5],"data_offsets":[23,43]}})";Bytes f(8+h.size()+43);le(f,0,h.size(),8);std::copy(h.begin(),h.end(),f.begin()+8);for(size_t i=8+h.size();i<f.size();++i)f[i]=uint8_t(i);auto tp=tensorports::split(f,6);req(tensorports::restore(tp)==f);
 for(unsigned j=0;j<6;++j){auto a=tp;a[j].push_back(0);reject([&]{tensorports::restore(a);});}
 std::cout<<"PASS four quantized ports + six mixed tensor ports: nonaligned lengths, 65,536 pivot inverses, malformed tables/maps/lanes\n";
}catch(const std::exception& ex){std::cerr<<ex.what()<<"\n";return 1;}}
