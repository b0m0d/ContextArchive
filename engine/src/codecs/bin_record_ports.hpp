#pragma once
#include "ac/common.hpp"
#include <array>
#include <algorithm>
#include <cmath>
#include <vector>

namespace ac::recordview {
// Finite, learned record view, not a file parser. Encoder-only discovery.
// All choices necessary for inversion are in lane 0; decoding never reruns it.
constexpr unsigned max_period=64;
constexpr size_t cap=16u<<20, rows_limit=2u<<20;
struct Hyp {unsigned period=0; double margin=0;};
inline int likeness(uint8_t a,uint8_t b){int d=std::abs(int(a)-int(b));return a==b?6:(d<=2||d>=254)?4:(a>>4)==(b>>4)?1:0;}
inline Hyp detect(ByteView b){
    if(b.size()<768||b.size()>cap)return {};
    const unsigned m=std::min<unsigned>(max_period,unsigned(b.size()/32));
    // Two spatially separated windows. Compare each lag against the median
    // of competing alignments in EACH window. A constant run does not pass.
    std::array<std::array<double,max_period+1>,2> scores{};
    std::array<double,2> ref{};
    for(unsigned w=0;w<2;++w){
        const size_t count=std::min<size_t>(768,b.size()/3);
        const size_t s=std::min(b.size()-count,b.size()*(w?2:1)/4);
        for(unsigned k=1;k<=m;++k){
            unsigned v=0; for(size_t j=s;j<s+count;++j)v+=likeness(b[j],b[j-k]);
            scores[w][k]=double(v)/(6*count);
        }
        auto copy=scores[w];std::sort(copy.begin()+1,copy.begin()+m+1);ref[w]=copy[(m+1)/2];
    }
    Hyp ret;double best=.055;
    for(unsigned k=2;k<=m;++k){
        const double d=std::min(scores[0][k]-ref[0],scores[1][k]-ref[1]);
        const double score=d-.0008*k; // discourage multiples of the fundamental
        if(score>best){best=score;ret={k,d};}
    }
    return ret;
}
inline double entropy(const std::array<unsigned,256>& h,unsigned n){
    double x=0;for(unsigned c:h)if(c)x+=double(c)*std::log2(double(n)/c);return x/n;
}
struct Field {uint8_t lane=0,delta=0,anchor=0,mode=0;double bits=0;};
inline std::vector<Bytes> split(ByteView b,size_t width){
    const auto hyp=detect(b); const unsigned p=hyp.period;
    if(width<4||width>8||!p)fail("binrecords1: no reproducible record period");
    const size_t totalrows=b.size()/p;
    if(totalrows<8||totalrows>rows_limit)fail("binrecords1: row count");
    std::vector<Field> f(p); const unsigned samples=unsigned(std::min<size_t>(256,totalrows-1));
    for(unsigned k=0;k<p;++k){
        std::array<unsigned,256> h{},d{};
        for(unsigned j=0;j<samples;++j){
            size_t i=(1+size_t(j)*(totalrows-1)/samples)*p+k;
            ++h[b[i]];++d[uint8_t(b[i]-b[i-p])];
        }
        double a=entropy(h,samples),e=entropy(d,samples);
        auto it=std::max_element(h.begin(),h.end());
        f[k].delta=e+.12<a; f[k].bits=f[k].delta?e:a;
        f[k].anchor=*it*10>=9*samples; f[k].mode=uint8_t(it-h.begin());
    }
    // Resolve global phase from the strongest reproducible field boundary.
    // Keeping the prefix raw permits shifted file headers. Reject rows that
    // contradict the learned constant fields and preserve them literally.
    unsigned phase=0;double jump=0;
    for(unsigned k=0;k<p;++k){double j=f[(k+p-1)%p].bits-f[k].bits;if(j>jump){jump=j;phase=k;}}
    std::rotate(f.begin(),f.begin()+phase,f.end()); const size_t rows=(b.size()-phase)/p,tail=(b.size()-phase)%p;
    unsigned anchors=0;std::vector<unsigned> rank(p);
    for(unsigned k=0;k<p;++k){anchors+=f[k].anchor;rank[k]=k;}
    std::stable_sort(rank.begin(),rank.end(),[&](unsigned a,unsigned z){return f[a].bits<f[z].bits;});
    for(unsigned j=0;j<p;++j)f[rank[j]].lane=uint8_t(2+j*(width-2)/p);
    std::vector<uint8_t> escaped(rows);size_t nbad=0;
    if(anchors)for(size_t r=0;r<rows;++r){
        unsigned bad=0;for(unsigned k=0;k<p;++k)bad+=f[k].anchor&&b[phase+r*p+k]!=f[k].mode;
        escaped[r]=bad*2>=anchors;nbad+=escaped[r];
    }
    if(nbad>rows/3)fail("binrecords1: inconsistent rows");
    std::vector<Bytes> v(width);auto& map=v[0];put_varint(map,b.size());put_varint(map,p);put_varint(map,phase);put_varint(map,nbad);
    for(auto a:f)map.push_back(uint8_t(a.lane*2+a.delta));
    auto& raw=v[1];raw.insert(raw.end(),b.begin(),b.begin()+phase);
    size_t next=0;
    for(size_t r=0;r<rows;++r)if(escaped[r]){
        put_varint(map,r-next);next=r+1;
        auto i=b.begin()+phase+r*p;raw.insert(raw.end(),i,i+p);
    }
    raw.insert(raw.end(),b.end()-tail,b.end());
    for(unsigned k=0;k<p;++k){
        auto& out=v[f[k].lane];uint8_t prev=0;
        for(size_t r=0;r<rows;++r)if(!escaped[r]){
            uint8_t val=b[phase+r*p+k];out.push_back(f[k].delta?uint8_t(val-prev):val);prev=val;
        }
    }
    return v;
}
inline Bytes restore(const std::vector<Bytes>& v){
    if(v.size()<4||v.size()>8)fail("binrecords1: arity");
    Reader map(v[0]);const uint64_t n=map.varint(),p=map.varint(),phase=map.varint(),bad=map.varint();
    if(!n||n>cap||p<2||p>max_period||phase>=p||phase>n)fail("binrecords1: header");
    const size_t rows=(n-phase)/p,tail=(n-phase)%p;
    if(!rows||rows>rows_limit||bad>rows/3||bad>map.remaining()||v[1].size()!=phase+bad*p+tail)fail("binrecords1: row budget");
    const auto fields=map.bytes(p);std::array<size_t,8> need{},pos{};
    for(auto f:fields){if((f>>1)<2||size_t(f>>1)>=v.size())fail("binrecords1: column");need[f>>1]+=rows-bad;}
    for(size_t lane=2;lane<v.size();++lane)if(need[lane]!=v[lane].size())fail("binrecords1: lane extent");
    std::vector<uint8_t> escape(rows);size_t next=0;
    for(size_t j=0;j<bad;++j){auto gap=map.varint();if(gap>=rows-next)fail("binrecords1: exception index");next+=gap;escape[next++]=1;}
    map.expect_end();Bytes out(n);std::copy_n(v[1].begin(),phase,out.begin());pos[1]=phase;
    for(size_t r=0;r<rows;++r)if(escape[r]){std::copy_n(v[1].begin()+pos[1],p,out.begin()+phase+r*p);pos[1]+=p;}
    std::copy_n(v[1].begin()+pos[1],tail,out.end()-tail);
    for(unsigned k=0;k<p;++k){unsigned lane=fields[k]>>1;uint8_t prev=0;
        for(size_t r=0;r<rows;++r)if(!escape[r]){
            uint8_t val=v[lane][pos[lane]++];if(fields[k]&1)val=uint8_t(val+prev);out[phase+r*p+k]=val;prev=val;
        }
    }
    return out;
}
}

