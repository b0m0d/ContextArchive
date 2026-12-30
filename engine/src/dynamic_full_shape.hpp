#pragma once
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace ac::dynamic {
inline std::vector<std::string_view> shape_fields(std::string_view x,std::string_view sep){
    std::vector<std::string_view> out;
    for(;;){const auto p=x.find(sep);out.push_back(x.substr(0,p));if(p==x.npos)return out;x.remove_prefix(p+sep.size());}
}
// RLE is an eligible reversible preprocessing operation, never a
// replacement for a mature terminal. For automatic candidates, require
// every path containing RLE to later finish in CM, Zstd or XZ/LZMA2 before
// a join. Unrelated independent leaves may still store original bytes.
inline bool rle_preprocessor_only(std::string_view spec){
    if(spec.find("rle.v1")==spec.npos)return true;
    auto through=[](std::string_view chain,bool& pending){
        for(auto token:shape_fields(chain,"->")){
            auto op=token.substr(0,token.find('('));
            if(op=="rle.v1")pending=true;
            else if(op=="cm.v1"||op=="zstd.v1"||op=="lzma2.xz.v1")pending=false;
            else if(op=="store.v1"&&pending)return false;
        }
        return true;
    };
    if(spec.find(':')==spec.npos){bool pending=false;return through(spec,pending)&&!pending;}
    std::map<std::string_view,bool> ready{{"in",false}};
    for(auto row:shape_fields(spec,"|")){
        auto p=shape_fields(row,":");if(p.size()!=3)return false;
        bool pending=false;
        for(auto port:shape_fields(p[0],"+")){
            auto it=ready.find(port);if(it==ready.end())return false;
            pending=pending||it->second;
        }
        if(p[1]=="join"&&pending)return false;
        if(!through(p[1],pending))return false;
        for(auto port:shape_fields(p[2],"+"))ready[port]=pending;
    }
    auto it=ready.find("out");return it!=ready.end()&&!it->second;
}
// Reject only proven impossible length contracts. Unknown length after a
// variable-size transform is deliberately not guessed. This is encoder-side
// preflight; the actual graph compiler and decoder remain authoritative.
inline bool full_shape_applicable(std::string_view spec,size_t raw){
    using Length=std::optional<size_t>;
    auto through=[](std::string_view chain,Length& len){
        for(auto token:shape_fields(chain,"->")){
            auto op=token.substr(0,token.find('('));
            if(op=="u32"||op=="bytes"||op=="delta32"||op=="zigzag"||op=="pack32"){
                if(len&&*len%4)return false;
                if(op=="pack32")len.reset();
                continue;
            }
            if(op=="store.v1"||op=="stride.v1"||op=="wordplane.v1"||op=="bcj.v2")continue;
            // Headers of these codecs are fixed, even for odd-length inputs.
            size_t extra=0;
            if(op=="bcj.v1"||op=="mtf.v1")extra=4;
            else if(op=="delta.v1"||op=="bitshuffle.v1")extra=5;
            else {len.reset();continue;}
            if(len){if(*len>std::numeric_limits<size_t>::max()-extra)return false;*len+=extra;}
        }
        return true;
    };
    if(spec.find(':')==spec.npos){Length len=raw;return through(spec,len);}
    std::map<std::string_view,Length> ready{{"in",raw}};
    for(auto row:shape_fields(spec,"|")){
        auto p=shape_fields(row,":");if(p.size()!=3)return true;
        const auto a=shape_fields(p[0],"+"),b=shape_fields(p[2],"+");
        if(a.empty()||b.empty())return true;
        auto it=ready.find(a.front());if(it==ready.end())return true;
        Length len=it->second;
        if(p[1]=="join"){
            len=size_t(0);
            for(auto k:a){
                auto j=ready.find(k);
                if(j==ready.end()||!j->second){len.reset();break;}
                if(*len>std::numeric_limits<size_t>::max()-*j->second)return false;
                *len+=*j->second;
            }
            ready[b.front()]=len;
        }else if(p[1]=="split"){
            for(size_t j=0;j<b.size();++j)
                ready[b[j]]=len?Length(*len/b.size()+(j<*len%b.size())):Length{};
        }else if(b.size()>1){
            // Text field lengths, decimal output lengths and complete
            // container-member boundaries require actual parsing; no pretest
            // here assumes their sampled lengths extend to the full input.
            for(auto k:b)ready[k]=Length{};
        }else{
            if(!through(p[1],len))return false;
            ready[b.front()]=len;
        }
    }
    return true;
}
}
