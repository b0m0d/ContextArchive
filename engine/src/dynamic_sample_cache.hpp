#pragma once
#include "ac/pipeline.hpp"
#include "ac/hash.hpp"
#include "ac/profile.hpp"
#include <algorithm>
#include <map>
#include <memory>
#include <list>

namespace ac::dynamic {
// Exact price of a completed real encode; deliberately no synthetic payload.
// This is used solely for sample comparisons, never for complete archives.
struct SamplePrice {
    size_t payload=0, nodes=0;
    uint64_t metadata=0;
    size_t inverse=0;
    uint64_t bytes() const {return payload+metadata+4*nodes;}
    static SamplePrice of(const ChainEncodeResult& e) {
        // serialize_metadata writes one u32 length followed by each metadata
        // item. Compute exactly without materializing another buffer.
        size_t n=0;for(const auto& m:e.node_metadata)n+=4+m.size();
        return {e.data.size(),e.node_metadata.size(),e.total_metadata_bytes,n};
    }
};
class SampleCostCache {
    struct Cost { std::string graph; SamplePrice price; };
    struct Input { Bytes data; std::vector<Cost> costs; };
    std::map<std::string,std::list<Input>> inputs_;
    struct Prefix {std::string graph;Bytes input;std::shared_ptr<const ChainEncodeResult> encoded;};
    std::map<std::string,std::list<Prefix>> prefixes_;
    size_t prefix_charge_=0,prefix_entries_=0,prefix_calls_=0,prefix_hits_=0;
    static constexpr size_t PrefixCap=4u<<20;
    size_t used_=0, entries_=0, cap_;
    size_t calls_=0, hits_=0, hit_bytes_=0;
    // Length framing is injective even when parameter keys contain graph
    // delimiters or NULs. Store all settings, not only codec names.
    static std::string graph_identity(const GraphChain& g) {
        std::string key;
        auto append=[&](std::string_view s){
            uint64_t n=s.size();for(unsigned i=0;i<8;++i)key.push_back(char(n>>(8*i)));
            key.append(s);
        };
        for(const auto& node:g){
            append(node.codec);
            const auto& p=node.params.values();
            uint64_t n=p.size();for(unsigned i=0;i<8;++i)key.push_back(char(n>>(8*i)));
            for(const auto& [name,value]:p){append(name);append(value);}
        }
        return key;
    }
public:
    static constexpr size_t MaxSample=64u<<10, MaxEntries=1024;
    explicit SampleCostCache(size_t cap=4u<<20):cap_(cap){}
    SampleCostCache(const SampleCostCache&)=delete;
    SampleCostCache& operator=(const SampleCostCache&)=delete;
    size_t hits()const{return hits_;}
    size_t calls()const{return calls_;}
    size_t used()const{return used_;}
    size_t entries()const{return entries_;}
    // A real immutable prefix may be reused both by residual discovery and
    // by a later terminalization of the exact same graph. No buffers or
    // results are shared across threads/blocks.
    std::shared_ptr<const ChainEncodeResult> encode_prefix(const GraphChain& g,ByteView x){
        ++prefix_calls_;
        if(x.size()>MaxSample||!cap_)return std::make_shared<const ChainEncodeResult>(encode_chain(g,x));
        const auto graph=graph_identity(g);
        if(graph.size()>16u*1024)return std::make_shared<const ChainEncodeResult>(encode_chain(g,x));
        const auto key=sha256_hex(sha256(x));
        if(auto i=prefixes_.find(key);i!=prefixes_.end())for(const auto& e:i->second)
            if(e.graph==graph&&e.input.size()==x.size()&&std::equal(e.input.begin(),e.input.end(),x.begin())){
                ++prefix_hits_;return e.encoded;
            }
        auto y=std::make_shared<const ChainEncodeResult>(encode_chain(g,x));
        const size_t charge=graph.size()*2+x.size()+2*y->data.size()+2*size_t(y->total_metadata_bytes)+y->node_metadata.size()*128+512;
        if(y->data.size()<=2*MaxSample&&prefix_entries_<128&&charge<=PrefixCap-prefix_charge_){
            prefixes_[key].push_back({graph,Bytes(x.begin(),x.end()),y});
            ++prefix_entries_;prefix_charge_+=charge;
        }
        return y;
    }
    ~SampleCostCache(){
        if(profile::enabled&&calls_)
            std::fprintf(stderr,"SEARCH_CACHE {\"calls\":%zu,\"hits\":%zu,\"hit_bytes\":%zu,\"stored\":%zu,\"charged_bytes\":%zu,\"prefix_calls\":%zu,\"prefix_hits\":%zu,\"prefix_charged_bytes\":%zu}\n",
                calls_,hits_,hit_bytes_,entries_,used_,prefix_calls_,prefix_hits_,prefix_charge_);
    }
    SamplePrice measure(const GraphChain& g, ByteView x){
        ++calls_;
        // Never use price cache for complete-sized inputs beyond this bound.
        // Calls still consume logical spend before entering this method.
        if(x.size()>MaxSample||!cap_)return SamplePrice::of(encode_chain(g,x));
        const auto graph=graph_identity(g);
        if(graph.size()>16u*1024)return SamplePrice::of(encode_chain(g,x));
        const auto key=sha256_hex(sha256(x));
        auto it=inputs_.find(key);Input* input=nullptr;
        if(it!=inputs_.end())for(auto& e:it->second){
            if(e.data.size()==x.size()&&std::equal(e.data.begin(),e.data.end(),x.begin())){
                input=&e;break;
            }
        }
        if(input)for(const auto& c:input->costs)if(c.graph==graph){
            ++hits_;hit_bytes_+=x.size();return c.price;
        }
        // If encode throws, it is deliberately not memoized.
        auto calculate=[&]()->SamplePrice{
            // encode_chain evaluates ordinary nodes in order; no external
            // state. A real intermediate can feed the same mature terminal
            // call without changing its actual payload or metadata price.
            const bool ordinary=g.size()>1&&std::none_of(g.begin(),g.end(),[](const auto& n){return n.codec=="dag.v1";});
            const bool mature=ordinary&&(g.back().codec=="cm.v1"||g.back().codec=="zstd.v1"||g.back().codec=="lzma2.xz.v1"||g.back().codec=="store.v1");
            if(!mature)return SamplePrice::of(encode_chain(g,x));
            validate_chain(g); // same complete graph legality before any prefix
            auto pre=encode_prefix(GraphChain(g.begin(),g.end()-1),x);
            auto q=measure(GraphChain{g.back()},pre->data);
            auto earlier=SamplePrice::of(*pre);
            q.metadata+=earlier.metadata;q.nodes+=earlier.nodes;q.inverse+=earlier.inverse;
            return q;
        };
        const auto price=calculate();
        // calculate may insert the same input while measuring a terminal
        // on unchanged residual bytes. Re-resolve rather than duplicate it.
        if(!input)if(auto f=inputs_.find(key);f!=inputs_.end())for(auto& e:f->second)
            if(e.data.size()==x.size()&&std::equal(e.data.begin(),e.data.end(),x.begin())){input=&e;break;}
        // Charge input once, sized strings, and conservative bookkeeping
        // overestimates for map/vector allocation and reserved capacities.
        const size_t charge=graph.size()*2+256+(input?0:x.size()+512);
        if(entries_<MaxEntries&&charge<=cap_-used_){
            if(!input){
                auto& e=inputs_[key].emplace_back();
                e.data.assign(x.begin(),x.end());input=&e;
            }
            input->costs.push_back({graph,price});
            used_+=charge;++entries_;
        }
        return price;
    }
};
}
