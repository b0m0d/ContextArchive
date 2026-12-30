#pragma once
// Part 2 layout v2: conservative change-point / content-anchor DP priced with
// graph-family byte rates sampled per unit (no full trial compression per edge).
//
// Rules from docs/goal section 4 kept here:
//   * edges are proposals only: the baseline partition (no cut / capacity fill)
//     is always in the candidate graph and is the default;
//   * candidate extra in-edges at each position are limited (incomingLimit);
//     baseline edges are never dropped by that limit;
//   * a plan is adopted only when its predicted saving exceeds the error margin
//     (max(marginBytes, marginRate * baselineCost));
//   * the DP minimises the estimated fixed edge costs; it is not a proof of
//     optimality of the final archive.
#include "ac/common.hpp"
#include "ac/course_dp.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>
#include <vector>

namespace ac {

struct CourseLayoutV2Config {
    // Large-file region: 64 KiB units, max 1 MiB window (the chunker gives us
    // one window at a time). Small-file group: one unit per file.
    std::size_t unit = 64u << 10;
    // "每个位置最多 L 条入边" applies to *extra* candidates; the baseline edge(s)
    // are always kept in addition. The boundary set itself is already filtered
    // (change points + anchors + baseline ends), so L=8 keeps every candidate
    // for a 16-unit window.
    std::size_t incomingLimit = 8;
    // Six-dimensional weighted-SSE distance between adjacent feature vectors.
    double changeThreshold = 0.05;
    // Long constant runs (>= anchorRunBytes) and natural record/line ends form
    // content anchors; anchors still only propose edges.
    std::size_t anchorRunBytes = 1024;
    // Adopt only when the predicted saving exceeds max(marginBytes, rate*cost).
    double marginBytes = 96.0;
    double marginRate = 0.005;
};

inline double course_layout_v2_distance(const CourseUnit& a, const CourseUnit& b) {
    double d = 0.0;
    for (std::size_t i = 0; i < a.features.size(); ++i) {
        const double x = a.features[i] - b.features[i];
        d += x * x;
    }
    return d;
}

inline std::vector<std::size_t> course_layout_v2_change_points(
        const std::vector<CourseUnit>& units, double threshold) {
    std::vector<std::size_t> out;
    for (std::size_t k = 1; k < units.size(); ++k)
        if (course_layout_v2_distance(units[k - 1], units[k]) > threshold) out.push_back(k);
    return out;
}

// Content anchors for a raw region window, snapped up to 64 KiB unit boundaries:
//   * both ends of a long constant run (>= runBytes);
//   * at a unit boundary where the previous byte ends a line/record
//     ('\n', '}', ']') or where a unit starts right after one.
// No edge is forced: anchors only enter the candidate set.
inline std::vector<std::size_t> course_layout_v2_region_anchors(
        ByteView window, std::size_t unit, std::size_t runBytes) {
    std::vector<std::size_t> out;
    if (unit == 0 || window.size() <= unit) return out;
    auto add = [&](std::size_t pos) {
        if (pos == 0 || pos >= window.size()) return;
        const std::size_t k = (pos + unit - 1) / unit;
        if (k > 0 && k * unit < window.size()) out.push_back(k);
    };
    for (std::size_t i = 0; i < window.size();) {
        std::size_t j = i + 1;
        while (j < window.size() && window[j] == window[i]) ++j;
        if (j - i >= runBytes) { add(i); add(j); }
        i = j;
    }
    for (std::size_t k = 1; k * unit < window.size(); ++k) {
        const unsigned char prev = window[k * unit - 1];
        if (prev == '\n' || prev == '}' || prev == ']') out.push_back(k);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// Content anchors for a small-file group: adjacent files that share a 16-byte
// prefix (e.g. versions / template records) propose a boundary.
inline std::vector<std::size_t> course_layout_v2_group_anchors(
        const std::vector<Bytes>& samples) {
    std::vector<std::size_t> out;
    for (std::size_t k = 1; k < samples.size(); ++k) {
        if (samples[k].size() >= 16 && samples[k - 1].size() >= 16 &&
            std::memcmp(samples[k].data(), samples[k - 1].data(), 16) == 0)
            out.push_back(k);
    }
    return out;
}

struct CourseLayoutV2Result {
    bool adopted = false;
    std::vector<std::size_t> ends;    // chosen segment ends (exclusive unit indices)
    std::vector<std::uint32_t> graphs; // argmin graph per chosen segment
    double baseline_cost = 0.0;
    double best_cost = 0.0;
    std::size_t change_points = 0;
    std::size_t anchors = 0;
    std::size_t boundaries = 0;
    std::size_t edges = 0;
};

// DP over unit boundaries.
//   bytes[k]      raw bytes of unit k
//   rate[k][g]    estimated variable bytes per raw byte of graph g on unit k
//   fixed[g]      per-segment fixed cost for graph g (chunk table + graph entry
//                 + sampled fixed intercept)
//   change_points / anchors : candidate boundaries in [1,n)
//   baseline_ends : the baseline partition's ends (e.g. {n} or capacity greedy)
//   cap           maximum raw bytes per segment
inline CourseLayoutV2Result course_layout_v2_solve(
        const std::vector<std::uint64_t>& bytes,
        const std::vector<std::vector<double>>& rate,
        const std::vector<double>& fixed,
        const std::vector<std::size_t>& change_points,
        const std::vector<std::size_t>& anchors,
        const std::vector<std::size_t>& baseline_ends,
        std::uint64_t cap,
        const CourseLayoutV2Config& cfg) {
    const std::size_t n = bytes.size();
    const std::size_t K = fixed.size();
    CourseLayoutV2Result result;
    result.change_points = change_points.size();
    result.anchors = anchors.size();
    if (n == 0) return result;
    const double inf = std::numeric_limits<double>::infinity();

    std::vector<std::size_t> boundaries{0, n};
    for (std::size_t k : change_points) if (k > 0 && k < n) boundaries.push_back(k);
    for (std::size_t k : anchors) if (k > 0 && k < n) boundaries.push_back(k);
    for (std::size_t k : baseline_ends) if (k > 0 && k < n) boundaries.push_back(k);
    std::sort(boundaries.begin(), boundaries.end());
    boundaries.erase(std::unique(boundaries.begin(), boundaries.end()), boundaries.end());
    result.boundaries = boundaries.size();

    std::vector<std::uint64_t> prefix(n + 1, 0);
    for (std::size_t k = 0; k < n; ++k) prefix[k + 1] = prefix[k] + bytes[k];

    const auto edge_cost = [&](std::size_t i, std::size_t j, std::uint32_t* argmin) {
        double best = inf;
        std::uint32_t best_g = 0;
        for (std::size_t g = 0; g < K; ++g) {
            double payload = 0.0;
            for (std::size_t k = i; k < j; ++k) payload += rate[k][g] * double(bytes[k]);
            const double cost = payload + fixed[g];
            if (cost < best) { best = cost; best_g = static_cast<std::uint32_t>(g); }
        }
        if (argmin) *argmin = best_g;
        return best;
    };

    // Baseline partition (always reachable).
    std::vector<std::pair<std::size_t, std::size_t>> baseline_edges;
    {
        std::size_t prev = 0;
        for (std::size_t e : baseline_ends) {
            if (e <= prev || e > n) continue;
            baseline_edges.emplace_back(prev, e);
            prev = e;
        }
        if (prev != n) baseline_edges.emplace_back(prev, n);
    }
    auto is_baseline_edge = [&](std::size_t i, std::size_t j) {
        for (const auto& e : baseline_edges) if (e.first == i && e.second == j) return true;
        return false;
    };
    double baseline_cost = 0.0;
    for (const auto& e : baseline_edges) baseline_cost += edge_cost(e.first, e.second, nullptr);
    result.baseline_cost = baseline_cost;

    // dp[j] over boundary positions only.
    const std::size_t B = boundaries.size();
    std::vector<double> dp(B, inf);
    std::vector<std::size_t> dp_segs(B, std::numeric_limits<std::size_t>::max());
    std::vector<std::size_t> dp_prev(B, B); // index into boundaries
    dp[0] = 0.0;
    dp_segs[0] = 0;
    for (std::size_t bj = 1; bj < B; ++bj) {
        const std::size_t j = boundaries[bj];
        std::vector<std::pair<double, std::size_t>> extras;
        for (std::size_t bi = 0; bi < bj; ++bi) {
            const std::size_t i = boundaries[bi];
            const std::uint64_t span = prefix[j] - prefix[i];
            if (span == 0 || span > cap) continue;
            if (dp[bi] == inf) continue;
            const bool baseline = is_baseline_edge(i, j);
            const double c = edge_cost(i, j, nullptr);
            ++result.edges;
            if (baseline) {
                const double cand = dp[bi] + c;
                const std::size_t segs = dp_segs[bi] + 1;
                if (cand < dp[bj] || (cand == dp[bj] &&
                    (segs < dp_segs[bj] || (segs == dp_segs[bj] && i < boundaries[dp_prev[bj]])))) {
                    dp[bj] = cand; dp_segs[bj] = segs; dp_prev[bj] = bi;
                }
            } else extras.emplace_back(c, bi);
        }
        std::sort(extras.begin(), extras.end());
        if (extras.size() > cfg.incomingLimit) extras.resize(cfg.incomingLimit);
        for (const auto& [c, bi] : extras) {
            const std::size_t cand_i = boundaries[bi];
            const double cand = dp[bi] + c;
            const std::size_t segs = dp_segs[bi] + 1;
            if (cand < dp[bj] || (cand == dp[bj] &&
                (segs < dp_segs[bj] || (segs == dp_segs[bj] && cand_i < boundaries[dp_prev[bj]])))) {
                dp[bj] = cand; dp_segs[bj] = segs; dp_prev[bj] = bi;
            }
        }
    }
    const std::size_t last = B - 1;
    result.best_cost = dp[last];
    const double margin = std::max(cfg.marginBytes, cfg.marginRate * baseline_cost);
    const bool baseline_is_dp_path = [&]() {
        // Compare predicted costs; ties keep the simple path.
        return !(std::isfinite(dp[last]) && dp[last] + margin < baseline_cost);
    }();
    if (baseline_is_dp_path) {
        result.adopted = false;
        result.ends = baseline_ends;
    } else {
        result.adopted = true;
        std::vector<std::size_t> ends;
        std::size_t b = last;
        while (b > 0) {
            ends.push_back(boundaries[b]);
            if (dp_prev[b] == B) { ends.clear(); break; }
            b = dp_prev[b];
        }
        std::reverse(ends.begin(), ends.end());
        if (ends.empty() || ends.back() != n) {
            result.adopted = false;
            result.ends = baseline_ends;
        } else {
            result.ends = std::move(ends);
        }
    }
    // argmin graph of each chosen segment (for reporting / later preferred graph).
    std::size_t prev = 0;
    for (std::size_t e : result.ends) {
        std::uint32_t g = 0;
        edge_cost(prev, e, &g);
        result.graphs.push_back(g);
        prev = e;
    }
    return result;
}

}  // namespace ac
