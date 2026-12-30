#pragma once
#include "media_packet_ports.hpp"
#include <map>
#include <vector>
namespace ac::mdatrefs {
// Native solid-frame view: original ACP retains member names and byte boundaries.
// Only top-level MP4 mdat bodies are de-duplicated; every candidate comparison is
// confirmed equality on the complete byte span. Hashes are hints, not identity.
constexpr size_t maxbytes=32u<<20,maxmdats=4096;
inline uint64_t tip(ByteView x){uint64_t h=14695981039346656037ull;auto add=[&](uint8_t b){h^=b;h*=1099511628211ull;};
   for(size_t i=0;i<x.size();++i)add(x[i]);return h;}
inline std::vector<Bytes> split(ByteView b,size_t n){
 if(n!=3||b.size()>maxbytes)fail("isomdatrefs1: arity/size");
 std::vector<Bytes> v(3);std::vector<std::pair<size_t,size_t>> refs,spans;std::vector<size_t> ids;
 std::map<std::pair<size_t,uint64_t>,std::vector<size_t>> buckets;
 size_t compared=0,dup=0,tail=0;
 media_packets::visit("isomedia1",b,[&](size_t p,size_t len){
   if(spans.size()>=maxmdats)fail("isomdatrefs1: too many bodies");auto& cell=buckets[{len,tip(b.subspan(p,len))}];
   size_t id=refs.size();
   for(auto k:cell){if(compared>3*maxbytes-len)fail("isomdatrefs1: comparison cap");compared+=len;
       if(!std::memcmp(b.data()+refs[k].first,b.data()+p,len)){id=k;++dup;break;}}
   if(id==refs.size()){if(cell.size()>=4)fail("isomdatrefs1: collision cap");cell.push_back(id);refs.emplace_back(p,len);}
   spans.emplace_back(p,len);ids.push_back(id);
 });
 if(!dup)fail("isomdatrefs1: no duplicate bodies");
 auto& head=v[0];put_varint(head,b.size());put_varint(head,refs.size());put_varint(head,spans.size());
 for(auto [p,len]:refs){put_varint(head,len);v[2].insert(v[2].end(),b.begin()+p,b.begin()+p+len);}
 for(size_t i=0;i<spans.size();++i){auto [p,len]=spans[i];put_varint(head,p-tail);put_varint(head,ids[i]);v[1].insert(v[1].end(),b.begin()+tail,b.begin()+p);tail=p+len;}
 v[1].insert(v[1].end(),b.begin()+tail,b.end());return v;
}
inline Bytes restore(const std::vector<Bytes>& v){
 if(v.size()!=3||v[0].size()>maxmdats*40ull+24||v[1].size()>maxbytes||v[2].size()>maxbytes)fail("isomdatrefs1: bounds");
 Reader h(v[0]);uint64_t raw=h.varint(),n=h.varint(),count=h.varint();
 if(raw>maxbytes||n==0||n>=count||count>maxmdats||v[1].size()>raw||v[2].size()>raw-v[1].size())fail("isomdatrefs1: dictionary bounds");
 std::vector<std::pair<size_t,size_t>> refs;size_t end=0;
 for(size_t i=0;i<n;i++){auto len=h.varint();if(!len||len>v[2].size()-end)fail("isomdatrefs1: dictionary length");refs.emplace_back(end,len);end+=size_t(len);}
 if(end!=v[2].size())fail("isomdatrefs1: trailing dictionary");
 Bytes out;out.reserve(raw);size_t at=0,next=0;
 for(size_t i=0;i<count;++i){auto gap=h.varint(),id=h.varint();if(id>=n||id>next||gap>v[1].size()-at||gap>raw-out.size())fail("isomdatrefs1: span");
   if(id==next)++next;auto [p,len]=refs[id];out.insert(out.end(),v[1].begin()+at,v[1].begin()+at+gap);at+=gap;
   if(len>raw-out.size())fail("isomdatrefs1: reference exceeds output");out.insert(out.end(),v[2].begin()+p,v[2].begin()+p+len);
 }h.expect_end();
 if(next!=n||v[1].size()-at!=raw-out.size())fail("isomdatrefs1: incomplete");out.insert(out.end(),v[1].begin()+at,v[1].end());return out;
}
}

