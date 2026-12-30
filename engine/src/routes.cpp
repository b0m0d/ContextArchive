#include "ac/routes.hpp"
#include "ac/unified.hpp"
#include "ac/profile.hpp"
#include "codecs/typed_streams.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>

namespace ac {
namespace {
struct Schema {
    std::string op;
    unsigned cols=0;
    uint32_t numeric=0;
};

Schema inspect(ByteView sample) {
    for (const auto& [sep,op]:std::array<std::pair<char,const char*>,3>{{{';',"ssv"},{'\t',"tsv"},{',',"csv"}}}) {
        bool quoted=false;
        unsigned col=0, rows=0;
        std::array<unsigned,25> hist{},digits{},length{};
        for (auto c:sample) {
            if (col<24) {digits[col]+=typed::digit(c); ++length[col];}
            if (!typed::field_end(c,quoted,sep)) continue;
            if (c!='\n') {++col; continue;}
            if (++col<=24) ++hist[col];
            ++rows;
            col=0;
        }
        unsigned n=std::max_element(hist.begin(),hist.end())-hist.begin();
        if (n<2 || hist[n]<3 || hist[n]*5<rows*4) continue;
        Schema schema{op,n,0};
        for (unsigned j=0;j<n;++j)
            if (digits[j]*10>length[j]*6) schema.numeric|=1u<<j;
        return schema;
    }
    return {};
}

// Independent evidence for decimal counters: the general byte histogram
// cannot see whether values in a particular column are nearly monotone.
bool has_counter(ByteView sample) {
    auto schema=inspect(sample);
    if (!schema.numeric) return false;
    const auto sep=schema.op=="csv" ? ',' : schema.op=="tsv" ? '\t' : ';';
    std::array<unsigned,24> rows{},close{},previous{};
    unsigned col=0,width=0,value=0;
    bool quoted=false,valid=true;
    for (auto c:sample) {
        if (!typed::field_end(c,quoted,sep)) {
            if (typed::digit(c) && width<9) { ++width; value=10*value+c-'0'; }
            else if (c!='\r') valid=false;
            continue;
        }
        if (valid && width>=3 && col<schema.cols && (schema.numeric&(1u<<col))) {
            if (rows[col] && value>previous[col] && value-previous[col]<=255) ++close[col];
            previous[col]=value;
            ++rows[col];
        }
        col=c=='\n' ? 0 : col+1;
        width=value=0;
        valid=true;
    }
    for (unsigned j=0;j<schema.cols;++j)
        if (rows[j]>=32 && close[j]*10>=rows[j]*9) return true;
    return false;
}

std::string numeric_branch(const std::string& in,const std::string& out) {
    return "|"+in+":numbers:s"+in+"+n"+in+"|s"+in+":zstd.v1:t"+in+
           "|n"+in+":delta32:d"+in+"|d"+in+":zigzag:z"+in+"|z"+in+
           ":pack32:p"+in+"|p"+in+":zstd.v1:b"+in+"|t"+in+"+b"+in+":join:"+out;
}

std::string columns(const Schema& s,bool typed) {
    std::string head="in:"+s.op+":", body, tail;
    unsigned nodes=s.cols+2;
    for (unsigned i=0;i<s.cols;++i) {
        std::string in="c"+std::to_string(i),out="o"+std::to_string(i);
        if (i) { head+="+"; tail+="+"; }
        head+=in;
        tail+=out;
        if (typed && (s.numeric&(1u<<i)) && nodes+6<=64) {
            body+=numeric_branch(in,out);
            nodes+=6;
        } else body+="|"+in+":zstd.v1:"+out;
    }
    return head+body+"|"+tail+":join:out";
}
}

bool table_prefix(ByteView data) {
    return inspect(data.first(std::min<size_t>(data.size(),16384))).cols!=0;
}

// Only trim a short suffix. An overlong record keeps a byte boundary,
// in which case the tentative parser may reject the block.
size_t record_boundary(ByteView data) {
    bool quoted=false;
    size_t end=0;
    for (size_t i=0;i<data.size();++i) {
        if (data[i]=='"') quoted=!quoted;
        if (!quoted && data[i]=='\n') end=i+1;
    }
    return data.size()-end<=std::min<size_t>(16384,data.size()/4) ? end : data.size();
}

std::string layout_key(ByteView sample) {
    auto s=inspect(sample);
    if (s.cols) return s.op+"/"+std::to_string(s.cols)+"/"+std::to_string(s.numeric);
    size_t ctrl=0,digits=0;
    for (auto c:sample) {
        ctrl+=c<9 || (c>13 && c<32);
        digits+=typed::digit(c);
    }
    if (ctrl>sample.size()/64) return "binary";
    return digits*5>sample.size() ? "log" : "text";
}

std::vector<Route> routes(ByteView data,size_t length) {
    if (data.empty()) fail("空块不能选图");
    if (!length) length=data.size();
    auto sample=data.first(std::min<size_t>(16384,data.size()));
    auto f=analyze(sample);
    Signals x=block_signals(sample,f);
    x[0]=std::log2(1.+length);
    const Schema s=inspect(sample);
    size_t digits=0,ctrl=0;
    std::array<uint8_t,8192> seen{};
    size_t hits=0;
    uint32_t word=0;
    for (size_t i=0;i<sample.size();++i) {
        const auto c=sample[i];
        ctrl+=c<9 || (c>13 && c<32);
        digits+=typed::digit(c);
        word=(word<<8)|c;
        if (i>=3) {
            auto& used=seen[(word*2654435761u)>>19];
            hits+=used;
            used=1;
        }
    }
    x[39]=double(hits)/sample.size();
    x[40]=double(digits)/sample.size();
    x[41]=s.cols;
    x[42]=std::popcount(s.numeric);
    std::vector<Route> out;
    auto add=[&](unsigned id,const std::string& text) {
        auto chain=graph_from_text(text);
        uint64_t overhead=6;
        for (const auto& node:chain) {
            overhead+=4+node.codec.size();
            for (const auto& [k,v]:node.params.values()) overhead+=4+k.size()+v.size();
        }
        x[43]=id;
        out.push_back({id,std::move(chain),x,overhead});
    };
    add(0,"zstd.v1(level=3)");
    if (length<8192 || length>(4u<<20)) return out;
    add(1,"zstd.v1(level=5)");
    if (ctrl>sample.size()/64) {
        add(2,"delta.v1(width=4)->zstd.v1");
        add(3,"bitshuffle.v1(block=32)->zstd.v1");
        if (length%4==0) add(4,"in:u32:a|a:delta32:b|b:zigzag:c|c:pack32:p|p:zstd.v1:out");
        add(8,"delta.v1(width=1)->zstd.v1");
    } else {
        if (digits*6>=sample.size()) add(5,numeric_branch("in","out").substr(1));
        if (s.cols) {
            add(6,columns(s,false));
            if (s.numeric) add(7,columns(s,true));
        }
    }
    return out;
}

Selection select_routes(ByteView data,const BlockModel* model,std::string_view goal,bool full,size_t length) {
    auto all=routes(data,length);
    Selection plan;
    plan.available=all.size();
    if (full) { plan.candidates=std::move(all); return plan; }
    size_t pick=0;
    const double n=length ? length : data.size();
    if (model) {
        auto base=model->predict(0,all[0].signals);
        plan.bytes=std::clamp(base[0]*n,0.,n+4);
        plan.encode_ns=base[1]*n;
        plan.decode_ns=base[2]*n;
        double best=std::max(128./n,goal=="size" ? .002 : .006);
        double extra=0;
        for (size_t i=1;i<all.size();++i) {
            auto p=model->predict(0,all[i].signals);
            // Forest 4 estimates 1 + (Z3 bytes - candidate bytes) / input bytes.
            const double gain=p[3]-1;
            const double overhead=all[i].graph_bytes/n;
            const double cost=goal=="size" ? 0 : .00045*p[1]+
                (goal=="decode" ? .016 : .001)*std::max(0.,p[2]-base[2]);
            // Size mode can replace a plain column challenger without
            // spending another full-block trial. The Zstd guard remains.
            const bool counter=goal=="size" && all[i].id==7 && n>=65536 &&
                has_counter(data.first(std::min<size_t>(data.size(),16384)));
            if (!counter && gain-overhead-cost<=best) continue;
            best=gain-overhead-cost;
            pick=i;
            extra=p[1]*n;
            plan.decode_ns=p[2]*n;
            plan.bytes=std::clamp((base[0]-std::max(0.,gain))*n,0.,n+4);
        }
        plan.encode_ns+=extra;
    } else {
        // Deterministic no-model fallback. Prefer columns and typed integers.
        for (size_t i=1;i<all.size();++i)
            if (all[i].id>=4 && all[i].id<=7) pick=i;
    }
    plan.candidates.push_back(std::move(all[0]));
    if (pick) {
        plan.preferred=all[pick].id;
        plan.candidates.push_back(std::move(all[pick]));
    }
    return plan;
}
} // namespace ac

namespace ac {
std::vector<size_t> region_lengths(ByteView window) {
    return plan_regions(window);
}

// Source compatibility for previous benchmark clients. The graph compiler
// now owns all automatic proposals and verification.
Selection stride_routes(ByteView data,bool,bool,bool,bool) {
    return compile_graph(data);
}
} // namespace ac
