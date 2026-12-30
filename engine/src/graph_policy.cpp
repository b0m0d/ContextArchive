#include "ac/graph_policy.hpp"
#include "ac/platform.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <fstream>
#include <numeric>

namespace ac {
namespace {
constexpr std::string_view vocab="LHRSDFMBWEUPZANJC";
constexpr size_t width=48, steps=7, parameters=41537;
template<size_t N> using Vec=std::array<float,N>;
using Hidden=Vec<width>;
using KV=std::array<Vec<3*width>,steps>;

unsigned columns(ByteView b) {
    unsigned n=1, max=1, rows=0;
    for (auto c:b) {
        if (c=='"') return 0;
        if (c==';') max=std::max(max,++n);
        if (c=='\n') { n=1; ++rows; }
    }
    return rows>=3 && max>=2 && max<=24 ? max : 0;
}

Vec<32> signals(ByteView b,unsigned cols,bool speed,bool swift=false) {
    std::array<double,256> p{};
    for (auto c:b) ++p[c];
    if (swift) {
        // Only features queried by the built-in tree and its table detector.
        // Avoid sorting 2048 words on the common non-numeric branch.
        Vec<32> selected{};
        auto feature=[](double v) { return float(std::nearbyint(v*1e6)/1e6); };
        for (auto& v:p) v/=b.size();
        selected[4]=feature(std::accumulate(p.begin()+48,p.begin()+58,0.));
        selected[6]=feature(p[10]); selected[7]=feature(p[44]);
        selected[8]=feature(p[59]); selected[9]=feature(p[9]);
        const size_t n=b.size()/4;
        Reader reader(b);
        uint32_t prev=reader.u32();
        size_t close=0;
        for (size_t j=1;j<n;++j) {
            const auto next=reader.u32();
            close+=std::abs(int64_t(std::bit_cast<int32_t>(next-prev)))<65536;
            prev=next;
        }
        selected[24]=feature(double(close)/(n-1));
        if (selected[24]>.95f) {
            std::vector<uint32_t> words(n);
            Reader second(b);
            for (auto& v:words) v=second.u32();
            std::sort(words.begin(),words.end());
            selected[29]=feature(double(std::unique(words.begin(),words.end())-words.begin())/n);
        }
        return selected;
    }
    double entropy=0;
    for (auto& v:p) {
        v/=b.size();
        if (v>0) entropy-=v*std::log2(v);
    }
    Vec<32> f{};
    size_t j=0;
    auto add=[&](double x){ f.at(j++)=float(std::nearbyint(x*1e6)/1e6); };
    add(entropy/8);
    add(*std::max_element(p.begin(),p.end()));
    add(p[0]); add(p[255]);
    add(std::accumulate(p.begin()+48,p.begin()+58,0.));
    add(std::accumulate(p.begin()+32,p.begin()+127,0.));
    for (auto i:{10,44,59,9}) add(p[i]);
    for (size_t k:{1,2,3,4,8,16,32,64}) {
        size_t count=0;
        for (size_t i=k;i<b.size();++i) count+=b[i]==b[i-k];
        add(double(count)/(b.size()-k));
    }
    std::vector<uint32_t> u(b.size()/4);
    Reader r(b);
    for (auto& v:u) v=r.u32();
    for (auto k:{256u,65536u,1u<<24})
        add(double(std::count_if(u.begin(),u.end(),[&](auto v){return v<k;}))/u.size());
    for (int k:{2,32,256,65536}) {
        size_t count=0;
        for (size_t i=1;i<u.size();++i)
            count+=std::abs(int64_t(std::bit_cast<int32_t>(u[i]-u[i-1])))<k;
        add(double(count)/(u.size()-1));
    }
    for (size_t k=0;k<4;++k) {
        size_t count=0;
        for (size_t i=k;i<b.size();i+=4) count+=b[i]==0;
        add(double(count)/((b.size()+3-k)/4));
    }
    std::sort(u.begin(),u.end());
    add(double(std::unique(u.begin(),u.end())-u.begin())/u.size());
    f[30]=float(cols)/24;
    f[31]=speed ? .5f : 0;
    return f;
}

// Parameters follow PyTorch named_parameters order. Each step consumes the
// same weights with newly cached K/V. Decoder never needs this routine.
template<size_t M,size_t N>
Vec<M> linear(const float*& w,const Vec<N>& x) {
    Vec<M> y{};
    const float* bias=w+M*N;
    for (size_t i=0;i<M;++i) {
        y[i]=std::inner_product(x.begin(),x.end(),w,bias[i]);
        w+=N;
    }
    w+=M;
    return y;
}
void normalize(Hidden& x,const Hidden& residual,const float* w) {
    for (size_t i=0;i<width;++i) x[i]+=residual[i];
    float mean=std::accumulate(x.begin(),x.end(),0.f)/width;
    float sum=0;
    for (auto& a:x) { a-=mean; sum+=a*a; }
    float scale=1.f/std::sqrt(sum/width+1e-5f);
    for (size_t i=0;i<width;++i) x[i]=x[i]*scale*w[i]+w[width+i];
}
Hidden layer(const float*& w,Hidden x,KV& cache,size_t pos) {
    const auto& qkv=cache[pos]=linear<144>(w,x);
    Hidden att{};
    for (size_t h=0;h<width;h+=12) {
        Vec<steps> prob{};
        for (size_t i=0;i<=pos;++i)
            prob[i]=std::inner_product(qkv.begin()+h,qkv.begin()+h+12,
                                      cache[i].begin()+width+h,0.f)/std::sqrt(12.f);
        const float peak=*std::max_element(prob.begin(),prob.begin()+pos+1);
        float sum=0;
        for (size_t i=0;i<=pos;++i) sum+=(prob[i]=std::exp(prob[i]-peak));
        for (size_t i=0;i<=pos;++i)
            for (size_t k=h;k<h+12;++k) att[k]+=prob[i]/sum*cache[i][2*width+k];
    }
    auto a=linear<48>(w,att);
    constexpr size_t ff=96*48+96+48*96+48;
    normalize(a,x,w+ff);
    auto hidden=linear<96>(w,a);
    for (auto& v:hidden) v=std::max(v,0.f);
    auto b=linear<48>(w,hidden);
    normalize(b,a,w+2*width);
    w+=4*width;
    return b;
}

std::string allowed(std::string s,unsigned cols,bool aligned) {
    const std::string terms="LHRS";
    if (s.empty()) return terms+"DFMBWEN"+(aligned?"U":"")+(cols?"C":"");
    if (s.front()=='C') return s.size()==1 ? terms : "";
    if (s.front()=='N') {
        if (s.size()==1) return terms;
        if (s.back()=='J') return "";
        if (s.size()>2 && s.back()=='P') return "J"+terms;
        if (s.size()>2 && terms.find(s.back())!=terms.npos) return "J";
        s="U"+s.substr(2);
    }
    if (s.front()=='U') {
        switch (s.back()) {
            case 'U': return "AP";
            case 'A': return "Z";
            case 'Z': return "P";
            case 'P': return terms;
            default: return "";
        }
    }
    if (terms.find(s.back())!=terms.npos) return "";
    auto opts=terms;
    if (s.size()==1) for (char c:std::string_view("DFMBE")) if (c!=s[0]) opts+=c;
    return opts;
}
std::string compile(const std::string& s,unsigned cols) {
    static const std::map<char,std::string> ops{
        {'L',"lz77h.v1(level=3)"},{'H',"lz77h.v1(level=8)"},{'R',"rans.v1"},{'S',"store.v1"},
        {'D',"delta.v1(width=1)"},{'F',"delta.v1(width=4)"},{'M',"mtf.v1"},
        {'B',"bitshuffle.v1"},{'W',"bwt.v1"},{'E',"rle.v1"},
        {'T',"lzrans.v1"},{'A',"delta32"},{'Z',"zigzag"},{'P',"pack32"}};
    if (s[0]=='C') {
        std::string g="in:ssv:",b,j;
        for (unsigned i=0;i<cols;++i) {
            auto id=std::to_string(i);
            g+=(i?"+c":"c")+id;
            b+="|c"+id+":"+ops.at(s[1])+":o"+id;
            j+=(i?"+o":"o")+id;
        }
        return g+b+"|"+j+":join:out";
    }
    if (s[0]=='U' || s[0]=='N') {
        const bool num=s[0]=='N';
        std::string g=num ? "in:numbers:s+n|s:"+ops.at(s[1])+":t" : "in:u32:n";
        std::string prev="n";
        for (size_t i=num ? 2 : 1;i<s.size()-num;++i) {
            auto port=i+1==s.size()?std::string("out"):"p"+std::to_string(i-(num ? 2 : 1));
            g+="|"+prev+":"+ops.at(s[i])+":"+port;
            prev=port;
        }
        return num ? g+"|t+"+prev+":join:out" : g;
    }
    std::string g;
    for (auto c:s) g+=(g.empty()?"":"->")+ops.at(c);
    return g;
}
} // namespace

GraphPolicy::GraphPolicy(const std::string& path) {
    if (path==":swift:") {
        swift_=true;
        // Low delta magnitude plus diversity identifies monotone integer streams.
        nodes_={{24,.95f,1,2,"-"},{0,0,0,0,"Y"},{29,.08f,3,4,"-"},
                {0,0,0,0,"Y"},{0,0,0,0,"UAZPS"}};
        return;
    }
    std::ifstream f(path_from_utf8(path),std::ios::binary);
    char magic[8];
    if (!f.read(magic,8)) fail("模型头缺失");
    if (std::string_view(magic,8)=="ACROUTE1") {
        // Forward edges guarantee termination. Never accept arbitrary codec text.
        unsigned count;
        if (!(f>>count) || !count || count>4095) fail("路由树大小无效");
        constexpr std::array<std::string_view,15> graphs{
            "S","L","H","R","DR","FR","MR","WMR","UAZPS","NLPSJ","NLAZPSJ","T","DT","X","Y"};
        nodes_.resize(count);
        for (unsigned i=0;i<count;++i) {
            auto& n=nodes_[i];
            f.width(16);
            if (!(f>>n.graph)) fail("路由节点缺失");
            if (n.graph=="-") {
                if (!(f>>n.feature>>n.threshold>>n.left>>n.right) ||
                    n.feature<0 || n.feature>=30 || !std::isfinite(n.threshold) ||
                    n.left<=i || n.right<=i || n.left>=count || n.right>=count)
                    fail("路由分支无效");
            } else if (std::find(graphs.begin(),graphs.end(),n.graph)==graphs.end())
                fail("路由编码器无效");
        }
        f>>std::ws;
        if (f.peek()!=EOF) fail("路由模型尾部无效");
        return;
    }
    weights_.resize(parameters);
    if (std::string_view(magic,8)!="ACGRAPH1" ||
        !f.read(reinterpret_cast<char*>(weights_.data()),parameters*4) || f.peek()!=EOF)
        fail("计算图模型文件无效");
    for (auto& v:weights_) {
        if constexpr (std::endian::native!=std::endian::little)
            std::reverse(reinterpret_cast<char*>(&v),reinterpret_cast<char*>(&v)+4);
        if (!std::isfinite(v) || std::abs(v)>100) fail("计算图模型参数无效");
    }
}

std::string GraphPolicy::generate(ByteView block,bool speed) const {
    if (block.size()<128) fail("Transformer 需要至少 128 字节");
    if (direct()) {
        const auto x=signals(block.first(std::min<size_t>(8192,block.size())),0,false,swift_);
        unsigned i=0;
        while (nodes_[i].graph=="-") {
            const auto& n=nodes_[i];
            i=x[n.feature]<=n.threshold ? n.left : n.right;
        }
        const auto& key=nodes_[i].graph;
        if (key=="X" || key=="Y") {
            if (x[4]>=0.25f && x[6]>0 && (x[7]+x[8]+x[9])>=0.02f) {
                auto g=table_graph(block.first(std::min<size_t>(16384,block.size())),true);
                if (!g.empty()) return g;
            }
            if (key=="Y") {
                // Detect dense relative branches, including code sections without a header.
                size_t candidates=0, relative=0;
                const auto n=std::min<size_t>(block.size(),16384);
                for (size_t j=0;j+4<n;++j) {
                    if ((block[j]&0xfe)!=0xe8) continue;
                    ++candidates;
                    relative+=block[j+4]==0 || block[j+4]==255;
                }
                if (relative*256>=n && relative*2>=candidates)
                    return "bcj.v1->lzrans.v2";
                return "lzrans.v2";
            }
            return "lzrans.v1";
        }
        if (key[0]=='U' && block.size()%4) return "lzrans.v1";
        return compile(key,0);
    }
    const unsigned cols=columns(block);
    const float* w=weights_.data();
    const auto input=linear<48>(w,signals(block.first(std::min<size_t>(8192,block.size())),cols,speed));
    const float* embeddings=w;
    const float* positions=w+(vocab.size()+1)*width;
    KV cache[2]{};
    std::string seq;
    for (size_t pos=0;pos<steps;++pos) {
        const auto opts=allowed(seq,cols,block.size()%4==0);
        if (opts.empty()) break;
        const auto token=seq.empty()?vocab.size():vocab.find(seq.back());
        Hidden x=input;
        for (size_t i=0;i<width;++i) x[i]+=embeddings[token*width+i]+positions[pos*width+i];
        w=positions+steps*width;
        for (auto& bank:cache) x=layer(w,x,bank,pos);
        const auto logits=linear<vocab.size()>(w,x);
        if (w!=weights_.data()+weights_.size()) fail("模型参数布局无效");
        seq+=*std::max_element(opts.begin(),opts.end(),[&](char a,char b) {
            return logits.at(vocab.find(a))<logits.at(vocab.find(b));
        });
    }
    if (!allowed(seq,cols,block.size()%4==0).empty()) fail("自动图未闭合");
    return compile(seq,cols);
}
} // namespace ac
