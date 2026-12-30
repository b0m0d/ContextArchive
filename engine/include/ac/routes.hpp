#pragma once
#include "ac/block_model.hpp"
namespace ac {
enum class Execution { chain, anchors, text, sparse };
struct Route {
    unsigned id;
    GraphChain chain;
    Signals signals;
    uint64_t graph_bytes;
    Execution execution=Execution::chain;
};
// Standard dag.v1 nodes only. A parser proposes routes, it never changes input.
std::vector<Route> routes(ByteView data,size_t length=0);
struct Selection {
    std::vector<Route> candidates;
    size_t available=0;
    double bytes=0, encode_ns=0, decode_ns=0;
    unsigned preferred=0;
    bool last_on_parse_error=false; // last candidate is conditional on a rejected table graph
};
// This policy only affects the encoder. Readers use the lowered ACP chain.
Selection compile_graph(ByteView input,std::string_view goal="balanced");
Selection select_routes(ByteView data,const BlockModel* model,std::string_view goal,bool full,size_t length=0);
std::vector<size_t> region_lengths(ByteView window);
Selection stride_routes(ByteView data, bool tune_text=false, bool sampled=false, bool anchors=false, bool compact=false);
#ifdef AC_WITH_ZSTD
// Only a selected single-node path can consume the input allocation.
Bytes tuned_frame(ByteView input,const CodecParams& params,Execution mode,
                  Bytes* owner,uint64_t overhead);
Bytes anchor_frame(ByteView input);
#endif
std::string layout_key(ByteView sample);
bool table_prefix(ByteView data);
size_t record_boundary(ByteView data);
}
