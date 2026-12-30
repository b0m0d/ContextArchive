#include "ac/block_model.hpp"
#include <algorithm>
#include "ac/platform.hpp"
#include <charconv>
#include <fstream>
#include <cmath>

namespace ac {
const std::vector<GraphChain>& model_chains() {
    static const std::vector<GraphChain> chains = [] {
        std::vector<GraphChain> result;
        for (auto text : {"store.v1", "rans.v1", "lz77h.v1(level=6)",
             "lz77h.v1(level=9,lazy=0)", "delta.v1(width=1)->rans.v1",
             "delta.v1(width=4)->rans.v1", "bitshuffle.v1(block=16)->rans.v1",
             "rle.v1->lz77h.v1(level=6)", "bwt.v1->mtf.v1->rans.v1",
             "delta.v1(width=1)->lz77h.v1(level=6)"})
            result.push_back(parse_chain(text));
        return result;
    }();
    return chains;
}

Signals block_signals(ByteView data, const Features& f) {
    Signals x{std::log2(data.size()+1.), f.entropy, f.delta_entropy, f.zero_ratio,
              f.run_ratio, f.printable_ratio, f.text_ratio, f.newline_ratio,
              double(f.executable_hint)};
    if (data.empty()) return x;
    for (unsigned i = 0; i < 256; ++i) {
        double p = double(f.histogram[i]) / data.size();
        x[9] += p > 0;
        x[10] = std::max(x[10], p);
        x[11] += p * p;
        x[12 + i / 16] += p;
    }
    // Bound the additional work for large blocks.
    data = data.first(std::min<std::size_t>(data.size(), 16384));
    int feature = 28;
    for (unsigned lag : {1, 2, 3, 4, 8, 16, 32, 64}) {
        if (lag < data.size()) {
            std::array<unsigned, 256> counts{};
            for (std::size_t i = lag; i < data.size(); ++i)
                ++counts[static_cast<unsigned char>(data[i] - data[i-lag])];
            const double n = double(data.size() - lag);
            x[feature] = counts[0] / n;
            for (auto count : counts) if (count)
                x[feature+1] -= count / n * std::log2(count / n);
        }
        feature += 2;
    }
    std::array<bool, 65536> seen{};
    for (std::size_t i = 1; i < data.size(); ++i) {
        auto& used = seen[(data[i-1] << 8) | data[i]];
        x[44] += used;
        used = true;
    }
    x[44] /= data.size();
    return x;
}

BlockModel::BlockModel(const std::string& path, bool routes) {
    std::ifstream file(path_from_utf8(path), std::ios::binary | std::ios::ate);
    auto length = file.tellg();
    if (length <= 0 || length > (8 << 20)) fail("块模型不存在或大小非法");
    std::string data(static_cast<std::size_t>(length), ' ');
    file.seekg(0);
    if (!file.read(data.data(), length)) fail("读取块模型失败");
    std::string_view input(data);
    auto token = [&]() {
        auto first = input.find_first_not_of(" \t\r\n");
        if (first == input.npos) fail("块模型截断");
        input.remove_prefix(first);
        auto text = input.substr(0, input.find_first_of(" \t\r\n"));
        input.remove_prefix(text.size());
        return text;
    };
    auto read = [&](auto& value) {
        auto text = token();
        auto end = text.data() + text.size();
        auto r = std::from_chars(text.data(), end, value);
        if (r.ec != std::errc{} || r.ptr != end) fail("非法块模型数值");
    };
    const auto magic = token();
    const bool v2 = magic == "ACBLOCK2";
    if ((routes ? magic!="ACROUTES1" : (!v2 && magic!="ACBLOCK1")) ||
        token()!="45" || token()!=(routes ? "1" : "10") ||
        token()!=((v2 || routes) ? "4" : "3"))
        fail("不兼容的块模型");
    for (auto& chain : models) {
      for (unsigned i = 0; i < ((v2 || routes) ? 4u : 3u); ++i) {
        auto& forest = chain[i];
        unsigned trees;
        read(trees);
        if (!trees || trees > 128) fail("模型树数量异常");
        auto load = [&](auto& self, unsigned depth) -> void {
            int feature;
            double value;
            read(feature);
            read(value);
            if (feature < -1 || feature >= 45 || !std::isfinite(value) ||
                depth > 12 || forest.nodes.size() >= 32768 ||
                (feature == -1 && std::abs(value) > 64)) fail("模型节点非法");
            auto index = forest.nodes.size();
            forest.nodes.push_back({feature, value, 0});
            if (feature >= 0) {
                self(self, depth + 1);
                forest.nodes[index].right = static_cast<unsigned>(forest.nodes.size());
                self(self, depth + 1);
            }
        };
        while (trees--) {
            forest.roots.push_back(static_cast<unsigned>(forest.nodes.size()));
            load(load, 0);
        }
      }
      if (routes) break;
    }
    if (input.find_first_not_of(" \t\r\n") != input.npos) fail("块模型存在多余数据");
}

double BlockModel::Forest::predict(const Signals& x) const {
    double result = 0;
    for (unsigned index : roots) {
        while (nodes[index].feature >= 0) {
            const auto& n = nodes[index];
            index = x[n.feature] <= n.value ? index+1 : n.right;
        }
        result += nodes[index].value;
    }
    return result;
}

std::array<double, 4> BlockModel::predict(unsigned index, const Signals& x) const {
    const auto& m = models.at(index);
    return {m[0].predict(x), std::expm1(std::clamp(m[1].predict(x), 0., 25.)),
            std::expm1(std::clamp(m[2].predict(x), 0., 25.)),
            std::expm1(std::clamp(m[3].predict(x), 0., 32.))};
}

std::vector<GraphChain> BlockModel::shortlist(const Signals& x, unsigned speed, unsigned memory) const {
    std::vector<std::pair<double, unsigned>> ranked;
    std::array<std::array<double, 4>, 10> values{};
    double max_time = 1, max_heap = 1;
    for (unsigned i = 1; i < models.size(); ++i) {
        // Ratio-only ranking needs one forest per chain, not four.
        values[i][0] = models[i][0].predict(x);
        if (speed) {
            for (unsigned j : {1u, 2u})
                values[i][j] = std::expm1(std::clamp(models[i][j].predict(x), 0., 25.));
        }
        if (memory) values[i][3] = std::expm1(std::clamp(models[i][3].predict(x), 0., 32.));
        max_heap = std::max(max_heap, values[i][3]);
        max_time = std::max(max_time, values[i][1] + values[i][2]);
    }
    for (unsigned i = 1; i < models.size(); ++i) {
        auto [ratio, enc, dec, peak] = values[i];
        ranked.emplace_back((100. - speed - memory)*ratio + speed*(enc+dec)/max_time + memory*peak/max_heap, i);
    }
    std::sort(ranked.begin(), ranked.end());
    return {model_chains()[ranked[0].second], model_chains()[ranked[1].second]};
}
} // namespace ac
