#pragma once
#include "dynamic_full_shape.hpp"
#include <map>

namespace ac::dynamic {
// Work policy, not a wire restriction. Never pretend the whole archive is the
// input of every leaf. Unknown sizes fall back conservatively to the old gate;
// exact residual lengths (when collected on this full input) take precedence.
inline constexpr bool floor_cm_allowed(size_t n){return n<=(32u<<20);}
inline constexpr bool floor_chunk_cm_allowed(size_t n){return n>(32u<<20)&&n<=(128u<<20);}
inline constexpr bool generic_block_search_allowed(size_t n){return n>=512&&n<=(128u<<20);}
inline constexpr bool large_graph_budget(size_t n){return n>(32u<<20);}
inline constexpr bool large_lzma_dict(size_t n){return n>(16u<<20);}
using KnownPortWidths=std::map<std::pair<std::string,size_t>,std::vector<size_t>>;
inline std::string_view backend_port_limit(std::string_view spec,size_t raw,const KnownPortWidths& known={}){
    using Length=std::optional<size_t>;
    auto cap=[&](std::string_view ops,Length& n)->std::string_view{
        for(auto step:shape_fields(ops,"->")){
            auto name=step.substr(0,step.find('('));
            if(name=="bwt.v1" && n.value_or(raw)>(16u<<20))return "full_bwt_work_cap";
            if(name=="cm.v1" && n.value_or(raw)>(8u<<20))return "full_cm_work_cap";
            if(name=="cm.v2" && n.value_or(raw)>(64u<<20))return "full_cm2_work_cap";
            if(name=="cmchunk.v1" && n.value_or(raw)>(128u<<20))return "full_cmchunk_work_cap";
            // Preserve only proven length contracts, never inferred sample proportions.
            if(name!="bytes"&&name!="u32"&&name!="delta32"&&name!="zigzag"&&name!="bitshuffle.v1"&&name!="mtf.v1")
                n.reset();
        }
        return {};
    };
    if(spec.find(':')==spec.npos){Length n=raw;return cap(spec,n);}
    std::map<std::string_view,Length> sizes{{"in",raw}};
    for(auto row:shape_fields(spec,"|")){
        auto f=shape_fields(row,":");if(f.size()!=3)return "invalid_port_shape";
        auto from=shape_fields(f[0],"+"),to=shape_fields(f[2],"+");
        Length n;if(from.size()==1){auto i=sizes.find(from[0]);if(i!=sizes.end())n=i->second;}
        if(to.size()>1){
            auto observed=known.find({std::string(f[1]),to.size()});
            for(size_t j=0;j<to.size();++j){
                if(f[0]=="in" && observed!=known.end() && observed->second.size()==to.size())
                    sizes[to[j]]=observed->second[j];
                else if(f[1]=="split" && n)sizes[to[j]]=*n/to.size()+(j<*n%to.size());
                else sizes[to[j]]=Length{};
            }
        }else if(f[1]=="join"){
            // Join stores lengths in metadata and concatenates exact bytes.
            size_t sum=0;bool all=true;
            for(auto key:from){
                auto it=sizes.find(key);
                if(it==sizes.end()||!it->second||*it->second>std::numeric_limits<size_t>::max()-sum){all=false;break;}
                sum+=*it->second;
            }
            sizes[to[0]]=all?Length(sum):Length{};
        }else{if(auto why=cap(f[1],n);!why.empty())return why;sizes[to[0]]=n;}
    }
    return {};
}
}
