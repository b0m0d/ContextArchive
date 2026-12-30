#include "ac/pipeline.hpp"
#include "codecs/typed_streams.hpp"
#include <algorithm>
#include <array>
#include "codecs/container_streams.hpp"

namespace ac {
// Only propose transformations. No file extension or detector can force
// a lossy parse; a complete block trial still decides whether the graph wins.
std::vector<GraphChain> structured_candidates(ByteView input) {
    std::vector<GraphChain> result;
    if (input.size()<512 || input.size()>typed::limit) return result;
    if (const auto op=container::detect(input); !op.empty()) {
        result.push_back(graph_from_text("in:"+op+":h+p|h:lz77h.v1:k|k+p:join:out"));
        result.push_back(graph_from_text("in:"+op+":h+p|h:lz77h.v1:k|p:lzrans.v1:q|k+q:join:out"));
        return result;
    }
    const auto sample=input.first(std::min<size_t>(input.size(),16384));
    size_t digits=0, controls=0, high_zero=0;
    for (size_t j=0;j<sample.size();++j) {
        const auto c=sample[j];
        digits+=typed::digit(c);
        controls+=c<9 || (c>13 && c<32);
        high_zero+=j%4==3 && (c==0 || c==255);
    }
    if (controls>sample.size()/64) {
        if (input.size()%4==0 && high_zero*8>sample.size()) {
            result.push_back(graph_from_text("in:u32:a|a:delta32:b|b:zigzag:c|c:pack32:out"));
            result.push_back(graph_from_text("in:u32:a|a:pack32:out"));
        }
        return result;
    }
    if (digits*4>=sample.size())
        result.push_back(graph_from_text("in:numbers:s+n|s:lz77h.v1:t|n:delta32:d|d:zigzag:z|z:pack32:p|t+p:join:out"));

    if (auto graph=table_graph(sample); !graph.empty())
        result.push_back(graph_from_text(graph));
    return result;
}

std::string table_graph(ByteView sample, bool strict) {
    for (auto [sep,op]:std::array<std::pair<char,const char*>,3>{{{';',"ssv"},{'\t',"tsv"},{',',"csv"}}}) {
        std::array<unsigned,25> hist{};
        size_t col=1;
        bool quoted=false;
        for (auto c:sample) {
            if (!typed::field_end(c,quoted,sep)) continue;
            if (c!='\n') { ++col; continue; }
            if (col<hist.size()) ++hist[col];
            col=1;
        }
        const size_t count=std::max_element(hist.begin(),hist.end())-hist.begin();
        if (count<2 || hist[count]<3) continue;
        if (strict && hist[count]*5u<4u*std::count(sample.begin(),sample.end(),'\n')) continue;
        std::string graph="in:"+std::string(op)+":", branches, join;
        for (size_t j=0;j<count;++j) {
            const auto id=std::to_string(j);
            graph+=(j?"+c":"c")+id;
            branches+="|c"+id+":lz77h.v1:o"+id;
            join+=(j?"+o":"o")+id;
        }
        return graph+branches+"|"+join+":join:out";
    }
    return {};
}
} // namespace ac
