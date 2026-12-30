#include "ac/dynamic_rank_model.hpp"
#include <algorithm>
#include <cmath>
#include <fstream>
#include <locale>
#include <map>

namespace ac {
namespace {
constexpr std::array<std::string_view,19> kinds={"delta","stride","bitshuffle","bcj","wordplane","recordcols","wrt","json","numbers","split","container","typed","other","zstd","lzma","cm","store","bwt","mtf"};
std::vector<std::string_view> split(std::string_view s,std::string_view sep){
    std::vector<std::string_view> out;
    for(;;){auto p=s.find(sep);out.push_back(s.substr(0,p));
        if(p==s.npos)return out;s.remove_prefix(p+sep.size());}
}
unsigned cls(std::string_view op){
    if(op.starts_with("json"))return 7;
    if(op=="csv"||op=="tsv"||op=="ssv"||op=="split")return 9;
    if(op=="office"||op=="png"||op=="pdf")return 10;
    if(op=="bytes"||op=="u32"||op=="zigzag"||op=="pack32"||op=="delta32")return 11;
    if(op.starts_with("lzma"))return 14;
    if(op.starts_with("cm"))return 15;
    size_t dot=op.find('.');op=op.substr(0,dot);
    for(unsigned i=0;i<kinds.size();++i)if(kinds[i]==op)return i;
    return 12;
}
bool terminal(unsigned k){return k>=13&&k<=16;}
struct Collector {
    DynamicGraph x{};
    unsigned nodes=0,leaves=0,splits=0,maxdepth=0;
    void add(std::string_view op,unsigned depth,bool first,unsigned arity,unsigned tails){
        unsigned k=cls(op);
        ++nodes;if(terminal(k))++leaves;
        if(arity>1)++splits;
        if(!terminal(k))maxdepth=std::max(maxdepth,depth);
        size_t at=5+4*k;
        x[at]+=1./8.;x[at+1]+=first?1.:0.;
        x[at+2]+=double(depth)/48.;x[at+3]+=tails?1./8.:0.;
        static constexpr std::array<std::string_view,6> params={"lag=","width=","block=","level=","step=","min_match="};
        for(unsigned j=0;j<params.size();++j){
            auto z=op.find(params[j]);unsigned v=0;
            if(z!=op.npos){z+=params[j].size();
                while(z<op.size()&&op[z]>='0'&&op[z]<='9'&&v<4096)v=10*v+(op[z++]-'0');
                x[81+j]+=std::log2(1.+std::min(v,4096u))/8.;
            }
        }
    }
    DynamicGraph finish(){x[0]=1.;x[1]=maxdepth/6.;x[2]=nodes/64.;x[3]=leaves/24.;x[4]=splits/8.;return x;}
};
}
DynamicData dynamic_data_features(ByteView sample,size_t n){
    DynamicData x{};x[0]=1.;x[1]=std::log2(double(std::max(n,size_t(1))))/24.;
    sample=sample.first(std::min<size_t>(sample.size(),4096));
    if(sample.empty())return x;
    std::array<size_t,256> hist{};unsigned eq=0,ascii=0,digits=0,nl=0;
    for(size_t i=0;i<sample.size();++i){unsigned c=sample[i];++hist[c];
        ascii+=(c>=32&&c<=126)||c==9||c==10||c==13;
        eq+=i&&c==sample[i-1];digits+=c>='0'&&c<='9';nl+=c==10;}
    double len=sample.size();unsigned distinct=0;
    for(size_t c:hist)if(c){x[2]+=c/len*std::log2(len/c)/8.;++distinct;}
    x[3]=hist[0]/len;x[4]=ascii/len;x[5]=distinct/256.;x[6]=eq/std::max(1.,len-1.);
    x[7]=digits/len;x[8]=nl/len;return x;
}
DynamicGraph dynamic_graph_features(std::string_view spec){
    Collector c;
    auto chain=[&](std::string_view s,unsigned d,bool first,unsigned arity){
        auto ops=split(s,"->");
        for(size_t j=0;j<ops.size();++j){
            auto k=cls(ops[j]);if(!terminal(k))++d;
            c.add(ops[j],d,first&&j==0,j==0?arity:1,j+1==ops.size()&&terminal(k));
        }
        return d;
    };
    if(spec.find(':')==spec.npos){chain(spec,0,true,1);return c.finish();}
    std::map<std::string_view,unsigned> ready{{"in",0}};
    // Runtime only receives topologically lowered, valid graph text. Reject
    // malformed descriptors defensively; no model feature extracts payload.
    for(auto s:split(spec,"|")){
        auto f=split(s,":");if(f.size()!=3)fail("invalid ranking graph");
        auto ins=split(f[0],"+"),outs=split(f[2],"+");
        unsigned d=0;for(auto i:ins){auto it=ready.find(i);if(it==ready.end())fail("invalid ranking graph edge");d=std::max(d,it->second);}
        if(f[1]!="join")d=chain(f[1],d,f[0]=="in",unsigned(outs.size()));
        for(auto o:outs)ready[o]=d;
    }
    return c.finish();
}
double DynamicRankModel::score(const DynamicData& x,const DynamicGraph& g) const {
    double v=0;
    for(size_t i=0;i<x.size();++i)for(size_t j=0;j<g.size();++j)v+=x[i]*g[j]*weights_[i*g.size()+j];
    return std::clamp(v,-12.,12.);
}
std::shared_ptr<const DynamicRankModel> load_dynamic_rank_model(const std::filesystem::path& path){
    // Read only a fixed number of bounded values; reject shorter, longer, or
    // nonfinite model files. Locale independent. Model cannot supply graph code.
    std::error_code ec;const auto bytes=std::filesystem::file_size(path,ec);
    if(ec||bytes>64u*1024u)fail("invalid or oversized dynamic rank model");
    std::ifstream f(path);f.imbue(std::locale::classic());
    std::string header;size_t nd=0,ng=0;
    if(!(f>>header>>nd>>ng)||header!="AC-DYNAMIC-RANK-1"||nd!=dynamic_data_dims||ng!=dynamic_graph_dims)
        fail("invalid dynamic rank model feature contract");
    DynamicRankModel::Weights w{};
    for(auto& v:w)if(!(f>>v)||!std::isfinite(v)||std::abs(v)>1e4)fail("invalid dynamic rank model coefficient");
    std::string tail;if(f>>tail)fail("trailing dynamic rank model bytes");
    return std::make_shared<const DynamicRankModel>(w);
}
}
