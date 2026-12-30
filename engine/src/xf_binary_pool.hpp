// Experimental reversible binary cross-member field plan. It reuses the
// existing recordview split/restore; indices on physical ports are NOT used
// as semantic field IDs. There are no file extension or dataset rules.
#pragma once
#include "codecs/bin_record_ports.hpp"
#include "xf_field_pool.hpp"
#include <span>
namespace ac::xf::binarypool {
using namespace ac::xf::fieldpool;
constexpr unsigned width=6;constexpr size_t maxchannels=248;
struct Spec{size_t n=0,p=0,phase=0,bad=0,good=0;std::vector<unsigned> fields;};
inline Spec spec(const Blob& map,size_t size){ac::Reader r(map);Spec s;
 s.n=r.varint();s.p=r.varint();s.phase=r.varint();s.bad=r.varint();need(s.n==size&&s.p>=2&&s.p<=ac::recordview::max_period&&s.phase<s.p&&s.phase<=size);
 size_t rows=(size-s.phase)/s.p;need(rows&&rows<=ac::recordview::rows_limit&&s.bad<=rows/3);s.good=rows-s.bad;
 for(auto f:r.bytes(s.p)){need((f>>1)>=2&&(f>>1)<width);s.fields.push_back(f);}size_t next=0;
 for(size_t i=0;i<s.bad;i++){auto gap=r.varint();need(gap<rows-next);next+=size_t(gap)+1;}r.expect_end();return s;}
inline void push(Blob& b,const Blob& p){v(b,p.size());b.insert(b.end(),p.begin(),p.end());}
inline Blob take(R& c,size_t cap){size_t n=c.get(cap);need(n<=c.b.size()-c.p);Blob b(c.b.begin()+c.p,c.b.begin()+c.p+n);c.p+=n;return b;}
// Same normalized position relative to *each member's learned phase*, same
// period and residual coding flag. Coarse empirical role gates prevent
// unrelated random/sparse/constant channels being assigned by slot number.
inline unsigned role(std::span<const uint8_t> a){size_t count=std::min<size_t>(a.size(),256);if(!count)return 0;std::array<unsigned,256> hist{};
 for(size_t i=0;i<count;i++)++hist[a[(i*a.size())/count]];auto dom=std::max_element(hist.begin(),hist.end());
 unsigned k=unsigned(dom-hist.begin());unsigned unique=0;for(auto n:hist)unique+=n!=0;
 if(*dom*8>=count*7)return 256+k;if(*dom*2>=count)return 16+(k>>4);return unique<12?2:unique<96?3:4;}
struct Meta{Blob map,raw;std::vector<unsigned> ids;bool detected=false;};
using Key=std::tuple<unsigned,unsigned,unsigned,unsigned>;
inline bool encode(const Blobs& files,Blob& out,std::vector<size_t>& lengths,std::string& desc,bool isolate){
 try{if(files.size()<2||files.size()>files_cap)return false;size_t total=0;
 for(auto& b:files){if(b.size()>bytes_cap-total)return false;total+=b.size();}
 std::map<Key,std::pair<size_t,unsigned>> visibility;std::map<std::pair<size_t,Key>,unsigned> slots;Blobs lanes;std::vector<Meta> metas(files.size());unsigned parsed=0;
 for(size_t i=0;i<files.size();i++){auto& raw=files[i];auto& m=metas[i];std::vector<ac::Bytes> ports;
 try{ports=ac::recordview::split(raw,width);}catch(const std::exception&){m.raw=raw;continue;}
 auto a=spec(ports[0],raw.size());m.map=std::move(ports[0]);m.raw=std::move(ports[1]);m.detected=true;++parsed;std::array<size_t,width> curs{};
 for(size_t k=0;k<a.p;k++){unsigned phy=a.fields[k]>>1;auto& lane=ports[phy];need(a.good<=lane.size()-curs[phy]);auto s=std::span<const uint8_t>(lane).subspan(curs[phy],a.good);curs[phy]+=a.good;
 Key key{unsigned(a.p),unsigned(k),a.fields[k]&1,role(s)};auto [view,newrole]=visibility.emplace(key,std::make_pair(i,1u));if(!newrole&&view->second.first!=i){view->second.first=i;++view->second.second;}
 auto [slot,ins]=slots.emplace(std::make_pair(isolate?i:0,key),unsigned(slots.size()));if(ins){if(lanes.size()>=maxchannels)return false;lanes.emplace_back();}
 unsigned id=slot->second;lanes[id].insert(lanes[id].end(),s.begin(),s.end());m.ids.push_back(id);}
 for(size_t port=2;port<width;port++)need(curs[port]==ports[port].size());
 }size_t shared=0;for(const auto& [k,w]:visibility)shared+=w.second>=2;if(!shared)return false;
 Blob ctrl{'B','F',1};v(ctrl,files.size());v(ctrl,lanes.size());Blob exceptions;
 for(auto& m:metas){ctrl.push_back(m.detected?1:0);v(ctrl,m.raw.size());exceptions.insert(exceptions.end(),m.raw.begin(),m.raw.end());if(m.detected){push(ctrl,m.map);for(auto id:m.ids)v(ctrl,id);}}
 v(ctrl,exceptions.size());for(auto& lane:lanes)v(ctrl,lane.size());if(ctrl.size()>wire_cap)return false;
 out=std::move(ctrl);lengths={out.size()};auto add=[&](const Blob& p){need(p.size()<=wire_cap-out.size());lengths.push_back(p.size());out.insert(out.end(),p.begin(),p.end());};
 add(exceptions);for(auto& lane:lanes)add(lane);desc=std::string(isolate?"scope=local;shared=0;eligible=":"scope=global;shared=")+std::to_string(shared)+";detected="+std::to_string(parsed)+";fields="+std::to_string(lanes.size());return true;
 }catch(const std::exception&){return false;}}
inline bool decode(const Blob& q,const std::vector<size_t>& sizes,Blobs& out){
 try{need(q.size()>=3&&q.size()<=wire_cap&&q[0]=='B'&&q[1]=='F'&&q[2]==1);size_t total=0;for(auto n:sizes){need(n<=bytes_cap-total);total+=n;}
 R c{q,3};size_t nm=c.get(files_cap),nf=c.get(maxchannels);need(nm==sizes.size()&&nf);std::vector<Meta> metas(nm);
 std::vector<Spec> specs(nm);std::vector<size_t> ext(nm),want(nf),begin(nf),pos(nf);
 size_t literal=0;
 for(size_t i=0;i<nm;i++){auto& m=metas[i];need(c.p<q.size()&&q[c.p]<=1);m.detected=q[c.p++]!=0;ext[i]=c.get(sizes[i]);literal+=ext[i];
 if(!m.detected){need(ext[i]==sizes[i]);continue;}m.map=take(c,bytes_cap);auto& a=specs[i];a=spec(m.map,sizes[i]);need(ext[i]==a.phase+a.bad*a.p+(a.n-a.phase)%a.p);
 for(size_t k=0;k<a.p;k++){unsigned id=unsigned(c.get(nf-1));need(a.good<=total-want[id]);want[id]+=a.good;m.ids.push_back(id);}}
 need(c.get(total)==literal);size_t all=literal;for(auto n:want){need(c.get(total)==n&&n<=total-all);all+=n;}need(all==total&&q.size()-c.p==all);
 size_t lit=c.p,b=c.p+literal;for(size_t i=0;i<nf;i++){begin[i]=b;b+=want[i];}
 Blobs result;for(size_t i=0;i<nm;i++){auto& m=metas[i];Blob raw(q.begin()+lit,q.begin()+lit+ext[i]);lit+=ext[i];
 if(!m.detected){result.push_back(std::move(raw));continue;}auto& a=specs[i];std::vector<ac::Bytes> ports(width);ports[0]=std::move(m.map);ports[1]=std::move(raw);
 for(size_t k=0;k<a.p;k++){unsigned id=m.ids[k],phy=a.fields[k]>>1;need(a.good<=want[id]-pos[id]);auto j=q.begin()+begin[id]+pos[id];ports[phy].insert(ports[phy].end(),j,j+a.good);pos[id]+=a.good;}
 auto file=ac::recordview::restore(ports);need(file.size()==sizes[i]);result.push_back(std::move(file));}
 need(pos==want);out=std::move(result);return true;}catch(const std::exception&){return false;}
}
} // namespace
