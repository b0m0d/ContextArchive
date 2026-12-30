// GCC 16.2 (MinGW) ICEs in EVRP while instantiating the tensor parser's
// std::sort in this large TU; keep all other release optimizations enabled.
#if defined(__MINGW32__) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 16 && __GNUC_MINOR__ == 2
#pragma GCC optimize("no-tree-vrp")
#endif
#include "dynamic_graph.hpp"
#include "dynamic_residual_ops.hpp"
#include "ac/archive_cost.hpp"
#include "codecs/adaptive_numeric_planes.hpp"
#include <chrono>
#include "dynamic_residual_search.hpp"
#include "backend_repr_probe.hpp"
#include "backend_branch_choice.hpp"
#include "codecs/deflate_tokens.hpp"

namespace ac {
namespace {
uint64_t payload_size(const ChainEncodeResult& e) {
    return e.data.size()+e.total_metadata_bytes+4*e.node_metadata.size();
}
}
#include "auto_archive_block.inc"
// free_auto_search.cpp is an independent translation unit.
} // namespace ac
