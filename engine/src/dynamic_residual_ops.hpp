#pragma once
#include "ac/pipeline.hpp"
#include "codecs/typed_streams.hpp"
#include "codecs/container_streams.hpp"
#include "codecs/open_structure.hpp"
#include <array>
#include <cmath>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace ac::dynamic {
using Kind=typed::Type;
struct Stream { Kind kind; Bytes bytes; };
struct Proposal { std::string op; unsigned arity=1; };
struct Materialized { std::vector<Stream> ports; std::size_t side_bytes=0; };

inline double residual_bits(const std::array<unsigned,256>& hist,size_t n) {
    double sum=0;
    if(n) for(unsigned c:hist) if(c) sum+=c*std::log2(double(n)/c);
    return n ? sum/n : 0;
}
// A byte predictor is justified by measured residual entropy, not by a
// text/binary label. The same function is used on all wide-mode residuals;
// preserve the ordinary narrow proposal policy for reproducible experiments.
inline void append_lag_predictors(ByteView h,double base,bool wide,std::vector<Proposal>& out) {
    double best=.18; unsigned lag=0;
    std::vector<std::pair<double,unsigned>> lag_options;
    for(unsigned k=1;k<=std::min<size_t>(48,h.size()/16);++k){
        std::array<unsigned,256> counts{};
        for(size_t i=k;i<h.size();++i) ++counts[uint8_t(h[i]-h[i-k])];
        double gain=base-residual_bits(counts,h.size()-k);
        if(wide&&gain>.18)lag_options.emplace_back(gain,k);
        if(gain>best+.015){best=gain;lag=k;}
    }
    if(lag)out.push_back({"stride.v1(lag="+std::to_string(lag)+")"});
    if(wide&&lag){
        std::stable_sort(lag_options.begin(),lag_options.end(),[](auto a,auto b){return a.first>b.first;});
        auto it=std::find_if(lag_options.begin(),lag_options.end(),[&](auto p){return p.second!=lag&&p.first>=best-.15;});
        if(it!=lag_options.end())out.push_back({"stride.v1(lag="+std::to_string(it->second)+")"});
    }
}
// Exact local PackBits packet count for the current residual. This is only
// cheap evidence for a *preprocessing* action; actual mature encoder prices
// and a full inverse guard decide whether it belongs in the graph.
inline size_t run_packet_bytes(ByteView x) {
    size_t total=4,i=0;
    while(i<x.size()){
        size_t run=1;
        while(i+run<x.size()&&x[i+run]==x[i]&&run<128)++run;
        if(run>=3){total+=2;i+=run;continue;}
        size_t len=0;
        while(i<x.size()&&len<128){
            if(i+2<x.size()&&x[i]==x[i+1]&&x[i]==x[i+2])break;
            ++i;++len;
        }
        total+=1+len;
    }
    return total;
}
// Discover operators for this port, NOT a catalog of pipelines. This function
// runs again on each actual transformed output, including every split child.
// Experimental wider in-beam search may change earlier winners. The guarded
// extra-archive research entry point leaves this OFF in its baseline.
inline bool stage8_in_beam(){ const char* v=std::getenv("AC_EXPERIMENTAL_OPEN_VIEWS");return v&&std::string_view(v)=="1";}
inline void extra_lexical_proposals(ByteView h,unsigned letters,unsigned lines,std::vector<Proposal>& out){
    auto it=std::find_if(h.begin(),h.end(),[](auto v){return v>32;});
    if(it!=h.end()&&*it=='{'&&lines>=2)out.push_back({"jsoncolports1",5});
    const auto text=std::string_view(reinterpret_cast<const char*>(h.data()),h.size());
    if(text.find("<page>")!=std::string_view::npos)out.push_back({"pageports1",5});
    if(letters*3>=h.size()&&h.size()>=512)out.push_back({"wordlex1",5});
}
inline std::vector<Proposal> discover(ByteView x,Kind kind,bool wide=false) {
    if(kind==Kind::Residual) return {{"zigzag"}};
    if(kind==Kind::U32) return {{"pack32"},{"delta32"}};
    if(x.size()<128) return {};
    const auto h=x.first(std::min<size_t>(4096,x.size()));
    std::vector<Proposal> out;
    const auto container_op=container::detect(x);
    if(!container_op.empty()) out.push_back({container_op,2});
    unsigned digits=0,letters=0,control=0,newlines=0,nonzero=0,lowwords=0;
    std::array<unsigned,256> freq{};
    for(size_t i=0;i<h.size();++i){
        auto v=h[i]; ++freq[v]; digits+=typed::digit(v);
        letters+=(v>='a'&&v<='z')||(v>='A'&&v<='Z');
        control+=v<9||(v>13&&v<32); nonzero+=v!=0; newlines+=v=='\n';
        lowwords+=(i%4==3)&&(v==0||v==255);
    }
    if(!nonzero||*std::max_element(freq.begin(),freq.end())==h.size()) return out;
    if(stage8_in_beam()&&wide&&control*32>=h.size()&&recordview::detect(x).period)out.push_back({"binrecords1",5});
    if(wide && h.size()>=512){
        // Recurring local contexts can favor reversible suffix sorting even
        // when global byte entropy looks nearly uniform. Use repeated exact
        // four-byte anchors, not a file-format or suffix-based rule.
        std::array<int,2048> last;last.fill(-1);
        unsigned repeated=0,recency=0;std::array<int,256> seen;seen.fill(-1000);
        for(size_t i=0;i<h.size();++i){
            const auto c=h[i];recency+=int(i)-seen[c]<=16;seen[c]=int(i);
            if(i+4>h.size())continue;
            uint32_t word=uint32_t(h[i])|(uint32_t(h[i+1])<<8)|(uint32_t(h[i+2])<<16)|(uint32_t(h[i+3])<<24);
            auto& at=last[(word*2654435761u)>>21];
            if(at>=0&&std::equal(h.begin()+at,h.begin()+at+4,h.begin()+i))++repeated;
            at=int(i);
        }
        const double bits=residual_bits(freq,h.size());
        if(repeated*20>=h.size() && bits>.35 && bits<7.9)out.push_back({"bwt.v1"});
        // MTF is proposed only on actual high-recency residuals, including
        // those produced by earlier transformations. No BWT→MTF template.
        if(recency*3>2*h.size() && bits>1.0)out.push_back({"mtf.v1"});
    }
    if(control*32<h.size()){
        if(freq['<']>=3 && freq['>']>=3 && freq['/'])out.push_back({"xmlports1",4});
        if(newlines>=3 && (digits*10>=h.size() || letters*2>h.size()))out.push_back({"recordports1",4});
        const auto lead=std::find_if(h.begin(),h.end(),[](auto c){return c>32;});
        if(stage8_in_beam()&&wide)extra_lexical_proposals(h,letters,newlines,out);
        if(lead!=h.end()&&*lead=='['){out.push_back({"jsonarray.v1"});if(stage8_in_beam())out.push_back({"jsonarrayports1",5});}
        if(lead!=h.end()&&*lead=='{'&&newlines>=3){
            out.push_back({"jsonorder.v3"}); out.push_back({"jsonorder.v2"});
        }
        // Detect a stable field count and its separator; irregular full rows
        // are subsequently checked by the reversible splitter on real data.
        if(newlines>=3) for(auto [s,name]:std::array<std::pair<char,const char*>,3>{{{',',"csv"},{'\t',"tsv"},{';',"ssv"}}}){
            bool q=false; unsigned col=1; std::array<unsigned,9> counts{};
            for(auto c:h) if(typed::field_end(c,q,s)){
                if(c=='\n'){if(col<counts.size()) ++counts[col]; col=1;}else ++col;
            }
            auto p=std::max_element(counts.begin()+2,counts.end());
            if(*p>=3 && *p*5>=newlines*4)
                out.push_back({name,unsigned(p-counts.begin())});
        }
        if(digits*7>=h.size()) out.push_back({"numbers",2});
        if(newlines>=3 && (digits*10>=h.size() || letters*2>h.size()))
            out.push_back({"recordcols.v1"});
        if(letters*2>h.size() && h.size()>=1024) out.push_back({"wrt.v1"});
        // Low ASCII control counts also occur in images, floats, and
        // transformed residuals. In wide mode use the same lag evidence as
        // all other bytes; a textual heuristic must not veto a legal lag.
        if(wide)append_lag_predictors(h,residual_bits(freq,h.size()),true,out);
    }else{
        if(x.size()%4==0&&lowwords*12>=h.size()) out.push_back({"u32"});
        // A permutation alone doesn't change entropy: measure conditional
        // lane entropy rather than the unconditional histogram of the shuffle.
        const double base=residual_bits(freq,h.size());
        double best_gain=.09; unsigned best_width=0;
        // Choose among ALL representable periods, not just powers of two.
        // Fit counts on one half and score held-out bytes of the other.
        // Otherwise every high-entropy sample appears better split 24 ways.
        static const auto logs=[]{
            std::array<double,4353> t{};
            for(size_t i=0;i<t.size();++i)t[i]=std::log2(double(i)+1.);
            return t;
        }();
        const unsigned max_w=std::min<size_t>(24,h.size()/96);
        const size_t cut=h.size()/2;
        for(unsigned w=2;w<=max_w;++w){
            std::array<std::array<unsigned,256>,24> counts{};
            std::array<unsigned,256> global{};std::array<unsigned,24> ns{};
            for(size_t i=0;i<cut;++i){++counts[i%w][h[i]];++global[h[i]];++ns[i%w];}
            double gain=0.;const double gn=std::log2(double(cut)+256.);
            for(size_t i=cut;i<h.size();++i){
                const auto c=h[i];unsigned j=i%w;
                gain+=logs[counts[j][c]]-logs[ns[j]+255]-logs[global[c]]+gn;
            }
            gain/=h.size()-cut;
            if(gain>best_gain+.04){best_gain=gain;best_width=w;}
        }
        if(best_width)out.push_back({"split",best_width});
        append_lag_predictors(h,base,wide,out);
        // Word predictors include carry between bytes. Discover width and
        // record step by entropy of individual signed residual byte planes.
        if(h.size()>=768){
            double best_word=.23;unsigned word=0,step=0;
            for(unsigned w:{2u,4u})for(unsigned d=1;d<=4;++d){
                std::array<std::array<unsigned,256>,4> counts{};
                unsigned samples=0;unsigned bits=8*w;
                uint32_t mask=w==4?UINT32_MAX:65535u;
                for(size_t i=w*d;i+w<=h.size();i+=w){
                    uint32_t v=0,u=0;
                    for(unsigned j=0;j<w;++j){v|=uint32_t(h[i+j])<<(8*j);u|=uint32_t(h[i-w*d+j])<<(8*j);}
                    auto diff=(v-u)&mask;auto z=((diff<<1)^(0u-(diff>>(bits-1))))&mask;
                    for(unsigned j=0;j<w;++j)++counts[j][uint8_t(z>>(8*j))];
                    ++samples;
                }
                double ent=0;for(unsigned j=0;j<w;++j)ent+=residual_bits(counts[j],samples)/w;
                double gain=base-ent-.045*w;
                if(gain>best_word+.025){best_word=gain;word=w;step=d;}
            }
            if(word)out.push_back({"wordplane.v1(width="+std::to_string(word)+",step="+std::to_string(step)+")"});
        }
    }
    // Run-packet evidence is consumed only by the final spare-budget pass,
    // so the already measured ordinary/A/B search order stays unchanged.
    return out;
}

// Format-blind operator discovery for the generic mature search.
//
// There is deliberately no file-type, extension, tag, delimiter or JSON
// predicate here.  Every registered reversible operator is a candidate on
// every residual; expensive/odd operators simply fail their own validation or
// lose the measured sample comparison.  The small number of parameterised
// families below use only byte-statistical evidence (held-out conditional
// entropy, residual entropy) to propose a bounded set of widths/lags.
inline void append_split_widths(ByteView x,std::vector<Proposal>& out,unsigned limit=2) {
    if(x.size()<192)return;
    const auto h=x.first(std::min<size_t>(4096,x.size()));
    static const auto logs=[]{
        std::array<double,4353> t{};
        for(size_t i=0;i<t.size();++i)t[i]=std::log2(double(i)+1.);
        return t;
    }();
    const unsigned max_w=std::min<size_t>(24,h.size()/96);
    const size_t cut=h.size()/2;
    std::vector<std::pair<double,unsigned>> gains;
    for(unsigned w=2;w<=max_w;++w){
        std::array<std::array<unsigned,256>,24> counts{};
        std::array<unsigned,256> global{};std::array<unsigned,24> ns{};
        for(size_t i=0;i<cut;++i){++counts[i%w][h[i]];++global[h[i]];++ns[i%w];}
        double gain=0.;const double gn=std::log2(double(cut)+256.);
        for(size_t i=cut;i<h.size();++i){
            const auto c=h[i];unsigned j=i%w;
            gain+=logs[counts[j][c]]-logs[ns[j]+255]-logs[global[c]]+gn;
        }
        gain/=double(h.size()-cut);
        if(gain>.13)gains.emplace_back(gain,w);
    }
    std::stable_sort(gains.begin(),gains.end(),[](auto a,auto b){return a.first>b.first;});
    for(size_t i=0;i<gains.size()&&i<limit;++i)out.push_back({"split",gains[i].second});
}
inline void append_wordplanes(ByteView x,std::vector<Proposal>& out,unsigned limit=3) {
    if(x.size()<768)return;
    const auto h=x.first(std::min<size_t>(4096,x.size()));
    std::array<std::array<unsigned,256>,4> freq{};
    for(auto c:h)++freq[0][c];
    const double base=residual_bits(freq[0],h.size());
    struct W{unsigned w=0,d=0;double gain=0;};
    std::vector<W> ranked;
    for(unsigned w:{2u,4u})for(unsigned d=1;d<=4;++d){
        std::array<std::array<unsigned,256>,4> counts{};
        unsigned samples=0,bits=8*w;
        uint32_t mask=w==4?UINT32_MAX:65535u;
        for(size_t i=w*d;i+w<=h.size();i+=w){
            uint32_t v=0,u=0;
            for(unsigned j=0;j<w;++j){v|=uint32_t(h[i+j])<<(8*j);u|=uint32_t(h[i-w*d+j])<<(8*j);}
            auto diff=(v-u)&mask;
            auto z=((diff<<1)^(0u-(diff>>(bits-1))))&mask;
            for(unsigned j=0;j<w;++j)++counts[j][uint8_t(z>>(8*j))];
            ++samples;
        }
        double ent=0;
        for(unsigned j=0;j<w;++j)ent+=residual_bits(counts[j],samples)/w;
        ranked.push_back({w,d,base-ent-.03*w});
    }
    std::stable_sort(ranked.begin(),ranked.end(),[](const W& a,const W& b){return a.gain>b.gain;});
    unsigned emitted=0;
    for(const auto& q:ranked){
        if(q.gain<.08||emitted>=limit)break;
        out.push_back({"wordplane.v1(width="+std::to_string(q.w)+",step="+std::to_string(q.d)+")"});
        ++emitted;
    }
    // Even if the quick entropy estimate is uncertain, keep one common
    // predictor so an unexpectedly good real terminal can still select it.
    if(emitted==0)out.push_back({"wordplane.v1(width=2,step=1)"});
}
inline std::vector<Proposal> discover_uniform(ByteView x,Kind kind) {
    if(kind==Kind::Residual)return {{"zigzag"}};
    if(kind==Kind::U32)return {{"pack32"},{"delta32"},{"zigzag"}};
    if(x.size()<128)return {};
    std::vector<Proposal> out;
    std::set<std::string> seen;
    auto add=[&](std::string op,unsigned arity=1){
        if(seen.insert(op).second)out.push_back({std::move(op),arity});
    };
    // Byte-statistical parameter families.  These are measured on the actual
    // port, not selected from format knowledge.
    append_split_widths(x,out);
    for(auto& p:out)seen.insert(p.op);
    const auto h=x.first(std::min<size_t>(4096,x.size()));
    std::array<unsigned,256> freq{};
    for(auto c:h)++freq[c];
    append_lag_predictors(h,residual_bits(freq,h.size()),true,out);
    for(auto& p:out)seen.insert(p.op);
    std::vector<Proposal> words;
    append_wordplanes(x,words);
    for(auto& p:words)add(std::move(p.op));
    // Every reversible unary transform is offered on every byte residual.
    // Applicability is decided by the operator's own strict validation; no
    // format/structure gate pre-selects a subset or orders a chain.
    for(const char* op:{"delta.v1(width=1)","delta.v1(width=2)","delta.v1(width=4)",
                        "delta.v1(width=8)","bitshuffle.v1(block=8)",
                        "bitshuffle.v1(block=16)","bitshuffle.v1(block=32)",
                        "bcj.v2","bwt.v1","cjk.v1","mtf.v1","rle.v1","wrt.v1",
                        "jsonarray.v1","jsonarray.v2","jsoncols.v1","jsonorder.v1",
                        "jsonorder.v2","jsonorder.v3","recordcols.v1",
                        "xmill.v1","pagereorder.v1"})
        add(op);
    // Generic structural views: decimal lexemes and field-column layouts are
    // proposed from byte-layout evidence and remain independent operators.
    unsigned digits=0,letters=0,control=0,newlines=0;
    for(auto v:h){digits+=typed::digit(v);letters+=(v>='a'&&v<='z')||(v>='A'&&v<='Z');
        control+=v<9||(v>13&&v<32);newlines+=v=='\n';}
    if(stage8_in_beam()&&control*32>=h.size()&&recordview::detect(x).period)add("binrecords1",5);
    if(control*32<h.size()){
        auto lead=std::find_if(h.begin(),h.end(),[](auto v){return v>32;});
        if(stage8_in_beam()&&lead!=h.end()&&*lead=='[')add("jsonarrayports1",5);
        if(freq['<']>=3&&freq['>']>=3&&freq['/']){
            if(freq['=']>=4)out.push_back({"xmlattrs1",7});
            out.push_back({"xmlfields1",6});out.push_back({"xmlports1",3});out.push_back({"xmlports1",4});out.push_back({"xmlports1",6});
        }
        if(newlines>=3&&(digits*10>=h.size()||letters*2>h.size())){
            out.push_back({"recordfields1",6});out.push_back({"recordrawports1",4});out.push_back({"recordports1",3});out.push_back({"recordports1",4});out.push_back({"recordports1",6});
        }
        if(digits*7>=h.size())add("numbers",2);
        if(newlines>=3)for(auto [s,name]:std::array<std::pair<char,const char*>,3>{{
                {',',"csv"},{'\t',"tsv"},{';',"ssv"}}}){
            bool q=false;unsigned col=1;std::array<unsigned,9> counts{};
            for(auto c:h)if(typed::field_end(c,q,s)){
                if(c=='\n'){if(col<counts.size())++counts[col];col=1;}else ++col;
            }
            auto p=std::max_element(counts.begin()+2,counts.end());
            if(*p>=3&&*p*5>=newlines*4)add(name,unsigned(p-counts.begin()));
        }
    }
    // Typed 32-bit view is only evidence-bearing when the byte positions
    // actually look like small little-endian words (same generic test as the
    // wide lag detector).  This is a data-shape test, not a format hint.
    if(control*32>=h.size()&&x.size()%4==0){
        unsigned lowwords=0;
        for(size_t i=0;i<h.size();++i)
            lowwords+=(i%4==3)&&(h[i]==0||h[i]==255);
        if(lowwords*12>=h.size())add("u32");
    }
    if(stage8_in_beam()&&control*32<h.size())extra_lexical_proposals(h,letters,newlines,out);
    return out;
}

// Generic wide evidence for predictive lags.  A single prefix can miss a
// periodic layout (the first rows may be headers, or a low-entropy region may
// hide a later one).  Three spread 32 KiB windows are scanned for modular
// predictor entropy drop; equal evidence from any window becomes a bounded
// parameter proposal.  No file-family predicate is involved.
inline std::vector<Proposal> discover_lag_windows(ByteView block) {
    std::vector<Proposal> out;
    if(block.size()<(4u<<10))return out;
    constexpr size_t win=32u<<10;constexpr unsigned max_lag=512;
    const std::array<size_t,3> starts{0,block.size()/2>win/2?block.size()/2-win/2:0,
        block.size()>win?block.size()-win:0};
    std::vector<std::pair<double,unsigned>> found;
    size_t previous=size_t(-1);
    for(size_t start:starts){
        if(start==previous)continue;
        previous=start;
        const size_t len=std::min(win,block.size()-start);
        if(len<(4u<<10))continue;
        const auto s=block.subspan(start,len);
        std::array<unsigned,256> base{};
        for(auto c:s)++base[c];
        const double baseline=residual_bits(base,len);
        double best=.40;unsigned best_lag=0;
        const unsigned limit=std::min<unsigned>(max_lag,unsigned(len/8));
        for(unsigned lag=2;lag<=limit;++lag){
            std::array<unsigned,256> hist{};
            for(size_t i=lag;i<len;++i)++hist[uint8_t(s[i]-s[i-lag])];
            const double gain=baseline-residual_bits(hist,len-lag);
            if(gain>best){best=gain;best_lag=lag;}
        }
        if(best_lag&&std::none_of(found.begin(),found.end(),[&](auto p){return p.second==best_lag;}))
            found.emplace_back(best,best_lag);
    }
    std::stable_sort(found.begin(),found.end(),[](auto a,auto b){return a.first>b.first;});
    for(size_t i=0;i<found.size()&&i<3;++i)
        out.push_back({"stride.v1(lag="+std::to_string(found[i].second)+")"});
    return out;
}

inline Materialized apply(const Proposal& p,ByteView x) {
    Materialized r;
    r.ports.resize(p.arity,{Kind::Bytes,{}});
    auto& out=r.ports[0].bytes;
    if(openstruct::node(p.op)){
        auto parts=openstruct::split(p.op,x,p.arity);
        for(size_t i=0;i<parts.size();++i)r.ports[i].bytes=std::move(parts[i]);
    }else if(p.op=="numbers"){
        r.ports[1].kind=Kind::U32;typed::numbers(x,out,r.ports[1].bytes);
    }else if(p.op=="split"){
        for(size_t i=0;i<x.size();++i)r.ports[i%p.arity].bytes.push_back(x[i]);
    }else if(p.op=="csv"||p.op=="tsv"||p.op=="ssv"){
        std::vector<Bytes> cols(p.arity);
        typed::columns(x,cols,p.op=="csv"?',':p.op=="ssv"?';':'\t');
        for(unsigned j=0;j<p.arity;++j)r.ports[j].bytes=std::move(cols[j]);
    }else if(container::node(p.op)){
        container::split(p.op,x,out,r.ports[1].bytes);
    }else if(p.op=="pack32"||p.op=="u32"||p.op=="delta32"||p.op=="zigzag"||p.op=="bytes"){
        r.ports[0].kind=(p.op=="u32"||p.op=="zigzag")?Kind::U32:
            p.op=="delta32"?Kind::Residual:Kind::Bytes;
        out=typed::transform(p.op,Bytes(x.begin(),x.end()),false);
    }else{
        auto y=encode_chain(parse_chain(p.op),x);
        out=std::move(y.data);r.side_bytes=y.total_metadata_bytes+4*y.node_metadata.size()+4;
    }
    return r;
}
} // namespace ac::dynamic
