#include "../../src/codecs/tensor_field_planes.hpp"
#include <iostream>
using namespace ac;
static void req(bool b){if(!b)throw std::runtime_error("tensorplanes test failed");}
static Bytes fixture(std::string h,Bytes data){Bytes r(8);for(unsigned j=0;j<8;++j)r[j]=uint8_t(uint64_t(h.size())>>(8*j));r.insert(r.end(),h.begin(),h.end());r.insert(r.end(),data.begin(),data.end());return r;}
int main(){try{
 const std::string good=R"({"h":{"shape":[3],"data_offsets":[4,10],"dtype":"F16"},"bf":{"data_offsets":[10,14],"shape":[2],"dtype":"BF16"},"raw":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"f":{"data_offsets":[14,30],"dtype":"F32","shape":[2,2]},"__metadata__":{"owner":"stage10"}}   )";
 Bytes body{0xff,1,2,0,0,0x80,1,0x7c,0xff,0x7f,1,0x7f,0x81,0xff,0,0,0,0x80,0,0,0x80,0x7f,1,0,0xc0,0x7f,4,0,0xc0,0xff};
 auto b=fixture(good,body);tensorplanes::Codec c;auto e=c.encode(b,{});req(e.data!=b&&e.data.size()==b.size()&&e.metadata.empty());req(c.decode(e.data,{},{}).data==b);
 std::vector<std::string> bad;
 for(auto pair:std::vector<std::pair<std::string,std::string>>{{"[4,10]","[3,9]"},{"[4,10]","[5,11]"},{"[2,2]","[200,200]"},{"[3]","[-3]"},{"BF16","NONE"},{"30]","31]"},{"[3]","[0,190000000]"},{"\"shape\":[3]","\"shape\":[3],\"shape\":[3]"},{"\"h\":","\"bf\":"}}){
  auto s=good;auto p=s.find(pair.first);req(p!=std::string::npos);s.replace(p,pair.first.size(),pair.second);bad.push_back(s);}
 for(const auto& s:bad){bool no=false;try{tensorplanes::trans(fixture(s,body),false);}catch(const ac::Error&){no=true;}req(no);}
 for(size_t n:{0u,4u,8u,17u,36u}){bool no=false;try{tensorplanes::parse(ByteView(b).first(n));}catch(const ac::Error&){no=true;}req(no);}
 std::cout<<"PASS typed F16/BF16/F32 + U8, out-of-order offsets, NaN/sign bit patterns, malformed headers/shapes/gaps/overlaps/truncations\n";
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
