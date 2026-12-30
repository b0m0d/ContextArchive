#pragma once
#include "ac/common.hpp"
#include "bin_record_ports.hpp"
#include "member_ports.hpp"
#include "periodic_ports.hpp"
#include "lexical_open_ports.hpp"
#include "tflite_quant_ports.hpp"
#include "tensor_stream_ports.hpp"
#include "y4m_temporal_ports.hpp"
#include "pcm_residual_ports.hpp"
#include "sqlite_page_ports.hpp"
#include "html_lex_ports.hpp"
#include <algorithm>
#include <string_view>
#include <vector>

namespace ac::openstruct {
// Versioned DAG primitives. Decoding needs only the graph and these bytes;
// the selector/search model is never consulted. Only explicitly recognised
// names can take this branch, so old DAG semantics are unchanged.
inline bool node(std::string_view op) {return op=="periodic1"||op=="memberports1"||op=="tflqports1"||op=="tensorports1"||op=="y4mpred1"||op=="pcmres1"||op=="sqlpage1"||lexports::node(op)||op=="htmllex1"||op=="binrecords1"||op=="jsonarrayports1"||op=="recordports1"||op=="recordfields1"||op=="recordrawports1"||op=="xmlports1"||op=="xmlfields1"||op=="xmlattrs1";}
inline bool width(size_t n){return n>=3&&n<=8;}
inline bool arity(std::string_view op,size_t n){return width(n)&&(op!="periodic1"||n==3)&&(op!="memberports1"||n==4)&&(op!="tflqports1"||n==4)&&(op!="tensorports1"||n==6)&&(op!="y4mpred1"||n==4)&&(op!="pcmres1"||n==3)&&(op!="sqlpage1"||n==6)&&(!(lexports::node(op)||op=="htmllex1")||n==5)&&(op!="binrecords1"||n>=4)&&(op!="jsonarrayports1"||n==5)&&(op!="xmlfields1"||n>=5)&&(op!="xmlattrs1"||n>=7)&&(op!="recordfields1"||n>=4);}
inline constexpr size_t limit=128u<<20, maxparts=32768, maxitems=2u<<20;
inline void charge(size_t& remaining,size_t n){if(n>remaining)fail("open structure: expanded output cap");remaining-=n;}
enum class Role : uint8_t { Schema, Order, Value, Literal };
struct Piece {size_t end; Role role;};
struct Cuts {
    std::vector<Piece> pieces;
    void end(size_t n,Role r){
        const size_t last=pieces.empty()?0:pieces.back().end;
        if(n==last)return;
        if(n<last||n>limit||pieces.size()>=maxparts)fail("open structure: partition limit");
        if(r!=Role::Value&&!pieces.empty()&&pieces.back().role==r)pieces.back().end=n;
        else pieces.push_back({n,r});
    }
};
struct Packed {Bytes bytes;Cuts cuts;};
std::vector<Bytes> json_array_split(ByteView,size_t);
Bytes json_array_restore(const std::vector<Bytes>&);
void record_pair(ByteView,Packed& typed,Packed& raw);
Bytes record_payload(ByteView,Cuts&,bool raw_columns);
std::vector<Bytes> xml_field_split(ByteView,size_t);
std::vector<Bytes> xml_fields_from_payload(ByteView,size_t,size_t);
std::vector<Bytes> xml_attrs_from_fields(std::vector<Bytes>,size_t);
Bytes xml_field_restore(const std::vector<Bytes>&);
std::vector<Bytes> xml_attr_split(ByteView,size_t);
Bytes xml_attr_restore(const std::vector<Bytes>&);
Bytes xml_payload(ByteView,Cuts&);
Bytes record_inverse(ByteView,size_t);
Bytes xml_inverse(ByteView,size_t);

// Port 0: inverse map + schema/markup, port 1: row/path controls;
// largest individual columns get a private lane, others share one lane
// in original order. Width=3 pools all value columns. An unoccupied tail
// is valid on full input even if the probe saw more fields.
inline std::vector<Bytes> partition(std::string_view op,size_t raw_n,size_t n,const Bytes& packed,const Cuts& cuts){
    if(cuts.pieces.empty()||cuts.pieces.back().end!=packed.size())fail("open structure: incomplete partition");
    const bool literals=op=="recordfields1";if(literals&&n<4)fail("recordfields1: arity");
    const size_t first_value=literals?3:2;
    std::vector<size_t> values;std::vector<unsigned> lane(cuts.pieces.size());
    auto start=[&](size_t i){return i?cuts.pieces[i-1].end:0;};
    auto length=[&](size_t i){return cuts.pieces[i].end-start(i);};
    for(size_t i=0;i<lane.size();++i){
        const auto role=cuts.pieces[i].role;
        if(role==Role::Value){values.push_back(i);lane[i]=unsigned(n-1);}
        else lane[i]=role==Role::Order?1:role==Role::Literal&&literals?2:0;
    }
    if(values.empty())fail("open structure: no value stream");
    std::stable_sort(values.begin(),values.end(),[&](size_t a,size_t b){return length(a)>length(b);});
    for(size_t j=0;j<std::min(n-1-first_value,values.size());++j)lane[values[j]]=unsigned(first_value+j);
    std::vector<Bytes> ports(n);auto& map=ports[0];
    put_varint(map,raw_n);put_varint(map,lane.size());
    for(size_t i=0;i<lane.size();++i)put_varint(map,(uint64_t(length(i))<<3)|lane[i]);
    for(size_t i=0;i<lane.size();++i){
        auto& out=ports[lane[i]];out.insert(out.end(),packed.begin()+start(i),packed.begin()+cuts.pieces[i].end);
    }
    return ports;
}
inline std::vector<Bytes> split(std::string_view op,ByteView raw,size_t n){
    if(!node(op)||!arity(op,n)||raw.empty()||raw.size()>limit)fail("open structure: invalid input");
    // A manually supplied graph has no writer offsets. Treat the input as
    // one literal member; automatic plans pass the actual split to the DAG.
    if(op=="memberports1"){
        if(raw.size()>memberports::member_cap)fail("memberports1: writer boundaries required");
        std::vector<Bytes> v(4);
        put_varint(v[0],raw.size());put_varint(v[0],1);v[0].push_back(0);
        put_varint(v[0],raw.size());v[3].assign(raw.begin(),raw.end());
        return v;
    }
    if(op=="periodic1")return periodic::split(raw,periodic::discover(raw.first(std::min(raw.size(),periodic::tile))));
    if(lexports::node(op))return lexports::split(op,raw,n);
    if(op=="tflqports1")return tflquant::split(raw,n);
    if(op=="tensorports1")return tensorports::split(raw,n);
    if(op=="y4mpred1")return y4m::split(raw,n);
    if(op=="pcmres1")return pcmres::split(raw,n);
    if(op=="sqlpage1")return sqlpages::split(raw,n);
    if(op=="htmllex1")return htmlview::split(raw,n);
    if(op=="binrecords1")return recordview::split(raw,n);
    if(op=="jsonarrayports1")return json_array_split(raw,n);
    if(op=="xmlattrs1")return xml_attr_split(raw,n);
    if(op=="xmlfields1")return xml_field_split(raw,n);
    Cuts cuts;auto packed=op=="xmlports1"?xml_payload(raw,cuts):record_payload(raw,cuts,op=="recordrawports1");
    return partition(op,raw.size(),n,packed,cuts);
}
// A session is tied to one immutable complete block. No global cache, no
// cross-file hash alias, no persistent memory or decoder dependency.
// The raw view may not outlive the caller's storage. Cached products contain
// owned bytes and cut offsets only. Capacity is charged for actual allocations
// including cut storage. Over-cap or unusual payloads fall back to split().
class Session {
    ByteView raw_;
    size_t cap_;
    Packed xml_,typed_,rawcols_;
    bool xml_seen_=false,records_seen_=false;
    size_t bytes_=0,peak_bytes_=0,scans_=0,hits_=0;
    static size_t charge_of(const Packed& p){
        return p.bytes.capacity()+p.cuts.pieces.capacity()*sizeof(Piece);
    }
    bool keep(Packed& to,Packed&& from){
        const size_t cost=charge_of(from);
        if(from.bytes.empty()||cost>cap_-bytes_)return false;
        bytes_+=cost;peak_bytes_=std::max(peak_bytes_,bytes_);to=std::move(from);return true;
    }
public:
    static constexpr size_t default_cap=24u<<20;
    explicit Session(ByteView raw,size_t cap=default_cap):raw_(raw),cap_(std::min(cap,default_cap)){}
    Session(const Session&)=delete;
    Session& operator=(const Session&)=delete;
    size_t scans()const{return scans_;}
    size_t hits()const{return hits_;}
    size_t retained_bytes()const{return bytes_;}
    size_t peak_bytes()const{return peak_bytes_;}
    std::vector<Bytes> ports(std::string_view op,size_t n){
        if(!node(op)||!arity(op,n)||raw_.empty()||raw_.size()>limit)fail("open structure: invalid input");
        if(op=="periodic1"||op=="memberports1"||op=="tflqports1"||op=="tensorports1"||op=="y4mpred1"||op=="pcmres1"||op=="sqlpage1"||lexports::node(op)||op=="htmllex1"||op=="binrecords1"||op=="jsonarrayports1"){++scans_;return split(op,raw_,n);}
        const bool xml=op.starts_with("xml");
        if(xml&&raw_.size()<=16u*1024*1024&&cap_>=raw_.size()){
            if(!xml_seen_){
                xml_seen_=true;Packed p;
                try{++scans_;p.bytes=xml_payload(raw_,p.cuts);keep(xml_,std::move(p));}catch(const Error&){}
            }else if(!xml_.bytes.empty())++hits_;
            if(!xml_.bytes.empty()){
                if(op=="xmlports1")return partition(op,raw_.size(),n,xml_.bytes,xml_.cuts);
                if(op=="xmlfields1")return xml_fields_from_payload(xml_.bytes,raw_.size(),n);
                return xml_attrs_from_fields(xml_fields_from_payload(xml_.bytes,raw_.size(),n-2),n);
            }
        }else if(!xml&&raw_.size()<=4u*1024*1024&&cap_>=2*raw_.size()){
            if(!records_seen_){
                records_seen_=true;Packed t,r;
                try{
                    ++scans_;record_pair(raw_,t,r);
                    // With insufficient room prefer the typed representation;
                    // the other view remains independently available.
                    keep(typed_,std::move(t));keep(rawcols_,std::move(r));
                }catch(const Error&){}
            }else if(!(op=="recordrawports1"?rawcols_:typed_).bytes.empty())++hits_;
            const auto& p=op=="recordrawports1"?rawcols_:typed_;
            if(!p.bytes.empty())return partition(op,raw_.size(),n,p.bytes,p.cuts);
        }
        ++scans_;return split(op,raw_,n);
    }
};
inline Bytes restore(std::string_view op,const std::vector<Bytes>& ports){
    if(!node(op)||!arity(op,ports.size()))fail("open structure: invalid graph");
    if(op=="memberports1")return memberports::restore(ports);
    if(op=="periodic1")return periodic::restore(ports);
    if(lexports::node(op))return lexports::restore(op,ports);
    if(op=="tflqports1")return tflquant::restore(ports);
    if(op=="tensorports1")return tensorports::restore(ports);
    if(op=="y4mpred1")return y4m::restore(ports);
    if(op=="pcmres1")return pcmres::restore(ports);
    if(op=="sqlpage1")return sqlpages::restore(ports);
    if(op=="htmllex1")return htmlview::restore(ports);
    if(op=="binrecords1")return recordview::restore(ports);
    if(op=="jsonarrayports1")return json_array_restore(ports);
    if(op=="xmlattrs1")return xml_attr_restore(ports);
    if(op=="xmlfields1")return xml_field_restore(ports);
    Reader map(ports[0]);const auto raw_n=map.varint(),count=map.varint();
    if(!raw_n||raw_n>limit||!count||count>maxparts||count>map.remaining())fail("open structure: invalid partition");
    struct Slice{unsigned lane;size_t n;};std::vector<Slice> seq;seq.reserve(size_t(count));
    size_t total=0;std::vector<size_t> consumed(ports.size());
    for(size_t i=0;i<count;++i){
        const auto v=map.varint();unsigned lane=unsigned(v&7);auto n=v>>3;
        if(lane>=ports.size()||!n||n>limit-total)fail("open structure: invalid span");
        seq.push_back({lane,size_t(n)});total+=size_t(n);consumed[lane]+=size_t(n);
    }
    if(consumed[0]!=map.remaining())fail("open structure: schema size");
    for(size_t i=1;i<ports.size();++i)if(consumed[i]!=ports[i].size())fail("open structure: lane size");
    std::vector<size_t> off(ports.size());off[0]=ports[0].size()-map.remaining();
    Bytes packed;packed.reserve(total);
    for(auto s:seq){
        auto p=ports[s.lane].begin()+off[s.lane];packed.insert(packed.end(),p,p+s.n);off[s.lane]+=s.n;
    }
    auto raw=op=="xmlports1"?xml_inverse(packed,size_t(raw_n)):record_inverse(packed,size_t(raw_n));
    if(raw.size()!=raw_n)fail("open structure: restored size");
    return raw;
}
} // namespace ac::openstruct
