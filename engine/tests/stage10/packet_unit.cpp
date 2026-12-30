#include "y4m_temporal_ports.hpp"
#include "container_streams.hpp"
#include <fstream>
#include <iostream>
using namespace ac;
int main(int argc,char**argv){
 auto round=[](const char* op,const Bytes& b){Bytes s,p;container::split(op,b,s,p);if(container::restore(op,s,p)!=b)fail("mismatch");return p.size();};
 auto reject=[](const char* op,const Bytes& b){try{Bytes s,p;container::split(op,b,s,p);}catch(const Error&){return true;}return false;};
 unsigned real=0,bad=0;
 for(int i=1;i<argc;++i){std::ifstream f(argv[i],std::ios::binary);if(!f)return 9;Bytes b(std::istreambuf_iterator<char>{f},{});if(!media_packets::signature("isomedia1",b))return 8;
    auto n=round("isomedia1",b);std::cout<<"mp4 "<<b.size()<<" payload "<<n<<"\n";++real;
    if(b.size()>15){b[0]=0xff;if(!reject("isomedia1",b))return 2;++bad;}}
 // Structural vectors, not playable sound/video. Lacing with empty pages,
 // unusual padding, maximum size field, ID3-like literal suffixes are opaque.
 Bytes og(27+2+258,0);std::copy_n("OggS",4,og.begin());og[26]=2;og[27]=255;og[28]=3;og[30]=231;round("oggpages1",og);
 og.pop_back();if(!reject("oggpages1",og))return 3;++bad;
 Bytes fl(4+4+34+4+3+5,0);std::copy_n("fLaC",4,fl.begin());fl[7]=34;fl[42]=0x84;fl[45]=3;fl[49]=255;fl[50]=248;round("flacframes1",fl);
 fl[45]=222;if(!reject("flacframes1",fl))return 4;++bad;
 Bytes avi={'R','I','F','F',28,0,0,0,'A','V','I',' ','L','I','S','T',16,0,0,0,'m','o','v','i','0','0','d','c',3,0,0,0,23,112,84,199};round("avipackets1",avi);
 avi[28]=8;if(!reject("avipackets1",avi))return 5;++bad;
 // Standard framing tests (byte-oriented, no sound or actual codec decode).
 Bytes eb={0x1a,0x45,0xdf,0xa3,0x87,0x42,0x82,0x84,'w','e','b','m',0x18,0x53,0x80,0x67,0xff,0x1f,0x43,0xb6,0x75,0x88,0xa3,0x86,0x81,0x00,0x00,0x80,0x78,0x79};round("ebmlblocks1",eb);
 auto broken=eb;broken.pop_back();if(!reject("ebmlblocks1",broken))return 6;++bad;
 Bytes ts(4*188,99);for(unsigned p=0;p<4*188;p+=188){ts[p]=0x47;ts[p+1]=1;ts[p+2]=22;ts[p+3]=0x10;}round("tspackets1",ts);
 ts[3]=0x30;ts[4]=250;if(!reject("tspackets1",ts))return 7;++bad;
 unsigned ytests=0;for(auto cs:{"mono","444","422","420jpeg","420mpeg2"}){
  unsigned W=13,H=9,Y=W*H,C=std::string_view(cs)=="444"?Y:std::string_view(cs)=="422"?((W+1)/2)*H:std::string_view(cs)=="mono"?0:((W+1)/2)*((H+1)/2);
  std::string head=std::string("YUV4MPEG2 W13 H9 F1:1 Ip C")+cs+"\n";Bytes b(head.begin(),head.end());
  for(unsigned i=0;i<18;++i){auto fm=std::string("FRAME Xtag=")+std::to_string(i)+"\n";b.insert(b.end(),fm.begin(),fm.end());
   for(unsigned j=0;j<Y+2*C;j++)b.push_back(uint8_t(j*7+(i>=9?i*119:0)));}
  auto lanes=y4m::split(b,4);if(y4m::restore(lanes)!=b)return 10;
  auto err=lanes;err[1].pop_back();try{y4m::restore(err);return 11;}catch(const Error&){}
  auto trunc=b;trunc.pop_back();try{y4m::split(trunc,4);return 12;}catch(const Error&){}
  ytests++;
 }
 std::cout<<" mux_roundtrips=2 y4m_width_chroma_keyframe="<<ytests<<"\n";
 std::cout<<"real_files="<<real<<" controlled_framing=3 rejected="<<bad<<"\n";
}
