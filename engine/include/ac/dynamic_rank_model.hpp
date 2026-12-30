#pragma once
#include "ac/common.hpp"
#include <array>
#include <filesystem>
#include <memory>

// Encoder-only feature contract shared by the training scripts. Each score is
// a predicted log size ratio relative to the plain terminal on the same input.
// No input IDs, names, file extensions, family labels, or measured full output
// bytes are available to inference.
namespace ac {
inline constexpr size_t dynamic_data_dims=9,dynamic_graph_dims=87;
using DynamicData=std::array<double,dynamic_data_dims>;
using DynamicGraph=std::array<double,dynamic_graph_dims>;
DynamicData dynamic_data_features(ByteView sample,size_t logical_size);
DynamicGraph dynamic_graph_features(std::string_view spec);
class DynamicRankModel {
public:
    using Weights=std::array<double,dynamic_data_dims*dynamic_graph_dims>;
    explicit DynamicRankModel(Weights w):weights_(w){}
    double score(const DynamicData& x,const DynamicGraph& z)const;
    double score(const DynamicData& x,std::string_view spec)const {
        return score(x,dynamic_graph_features(spec));
    }
private:
    Weights weights_;
};
std::shared_ptr<const DynamicRankModel> load_dynamic_rank_model(const std::filesystem::path& path);
}
