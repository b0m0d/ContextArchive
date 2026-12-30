#include "xmlslots.cpp"
#include <iostream>
namespace {using namespace ac;
void check(bool x){if(!x)throw std::runtime_error("unit failure");}
template<class F>bool rejects(F f){try{f();return false;}catch(const std::exception&){return true;}}
}
int main(){using namespace ac;
 xmlslots::Codec codec;std::string s="<?xml version='1.0'?><!DOCTYPE x [<!ENTITY ext SYSTEM 'file:///never-read'>]><r xmlns:q='x'>";
 for(size_t i=0;i<150;++i){s+="<q:p a='"+std::to_string(i)+"' b = \"line\nnext&amp;"+std::to_string(200-i)+"\"/>mixed&lt;x&gt;";
 if(i%3==0)s+="<!-- <q:p a='CDATA?'/> --><![CDATA[ <q:p a='NO'/>&unexpanded; ]]>";}
 s+="<unfinished a=\"notclosed";Bytes bytes(s.begin(),s.end());unsigned checks=0;
 for(size_t off=0;off<45;++off){auto src=ByteView(bytes).subspan(off);auto data=codec.encode(src,{}).data;auto out=codec.decode(data,{},{}).data;
  check(out==Bytes(src.begin(),src.end()));++checks;auto cut=data;cut.pop_back();check(rejects([&]{codec.decode(cut,{},{});}));++checks;auto bad=data;
  Reader r(bad);auto n=r.varint();(void)n;bad[bad.size()-r.remaining()]^=7;check(rejects([&]{codec.decode(bad,{},{});}));++checks;
  data.push_back(251);check(rejects([&]{codec.decode(data,{},{});}));++checks;}
 for(auto raw:{Bytes{},Bytes(2048,'x'),Bytes((2u<<20)+1,'<')}){check(rejects([&]{codec.encode(raw,{});}));++checks;}
 std::cout<<checks<<" XML slot checks passed\n";}
