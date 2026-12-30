// Layout v2 unit tests (Part 2, target doc section 4 / section 6 E):
//   * hand examples for change points, content anchors, baseline retention,
//     incomingLimit, margin and tie-breaking;
//   * brute-force enumeration over up to 12 units: the DP's best estimated cost
//     must equal the exhaustive optimum over the same boundary set, and the
//     adopted/rejected decision must match the documented margin rule.
// This checks optimality *of the estimate* only; the archive is still chosen by
// measured byte savings, not by the estimate.
#include "ac/course_layout_v2.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

using namespace ac;

static void check(bool ok, const std::string& what = {}) {
    if (!ok) throw std::runtime_error("check failed" + (what.empty() ? std::string() : ": " + what));
}

static bool near(double a, double b, double tol = 1e-9) {
    return std::abs(a - b) <= tol * std::max(1.0, std::max(std::abs(a), std::abs(b)));
}

// Independent reimplementation of the per-edge estimate in the solver:
// min over g of (sum rate[k][g] * bytes[k] + fixed[g]).
static double test_edge_cost(std::size_t i, std::size_t j,
                             const std::vector<std::uint64_t>& bytes,
                             const std::vector<std::vector<double>>& rate,
                             const std::vector<double>& fixed) {
    double best = std::numeric_limits<double>::infinity();
    for (std::size_t g = 0; g < fixed.size(); ++g) {
        double payload = 0.0;
        for (std::size_t k = i; k < j; ++k) payload += rate[k][g] * double(bytes[k]);
        best = std::min(best, payload + fixed[g]);
    }
    return best;
}

static double test_partition_cost(const std::vector<std::size_t>& ends,
                                  const std::vector<std::uint64_t>& bytes,
                                  const std::vector<std::vector<double>>& rate,
                                  const std::vector<double>& fixed,
                                  std::uint64_t cap, bool* ok = nullptr) {
    double cost = 0.0;
    bool feasible = true;
    std::size_t prev = 0;
    for (std::size_t e : ends) {
        if (e <= prev || e > bytes.size()) { feasible = false; break; }
        std::uint64_t span = 0;
        for (std::size_t k = prev; k < e; ++k) span += bytes[k];
        if (span == 0 || span > cap) { feasible = false; break; }
        cost += test_edge_cost(prev, e, bytes, rate, fixed);
        prev = e;
    }
    if (prev != bytes.size()) feasible = false;
    if (ok) *ok = feasible;
    return feasible ? cost : std::numeric_limits<double>::infinity();
}

// Exhaustive over every subset of interior boundaries (n <= 12 -> <= 2^11).
static double brute_force(const std::vector<std::size_t>& bounds,
                          const std::vector<std::uint64_t>& bytes,
                          const std::vector<std::vector<double>>& rate,
                          const std::vector<double>& fixed, std::uint64_t cap) {
    const std::size_t interior = bounds.size() >= 2 ? bounds.size() - 2 : 0;
    const std::size_t n = bytes.size();
    double best = std::numeric_limits<double>::infinity();
    const std::uint64_t total = 1ull << interior;
    for (std::uint64_t mask = 0; mask < total; ++mask) {
        std::vector<std::size_t> ends;
        for (std::size_t k = 0; k < interior; ++k)
            if (mask & (1ull << k)) ends.push_back(bounds[k + 1]);
        ends.push_back(n);
        bool ok = false;
        const double c = test_partition_cost(ends, bytes, rate, fixed, cap, &ok);
        if (ok) best = std::min(best, c);
    }
    return best;
}

static CourseLayoutV2Config zero_margin() {
    CourseLayoutV2Config cfg;
    cfg.marginBytes = 0.0;
    cfg.marginRate = 0.0;
    return cfg;
}

int main() {
    // ---- 1. change points: threshold on the six-dimensional SAD/SSE distance ----
    {
        std::vector<CourseUnit> units(4);
        units[0].features[0] = 0.0;
        units[1].features[0] = 0.0;   // distance 0 -> no change point
        units[2].features[0] = 0.5;   // 0.25 > 0.05 -> change point 2
        units[3].features[0] = 0.5;   // no change point
        auto cp = course_layout_v2_change_points(units, 0.05);
        check(cp == std::vector<std::size_t>({2}), "change points");
        check(course_layout_v2_change_points(units, 0.25).empty(), "change threshold strict >");
        check(course_layout_v2_distance(units[1], units[2]) == 0.25, "distance");
        check(course_layout_v2_change_points({}, 0.05).empty(), "empty change points");
    }

    // ---- 2. region content anchors: long constant run ends + line ends ----
    {
        const std::size_t unit = 64;
        Bytes window(unit * 64, 0);  // 4096 bytes, 64 units: long zero runs
        window[2100] = 2;            // zero run [0,2100) -> anchor ceil(2100/64)=33;
                                     // and [2101,4096) -> anchor 33 as well.
        window[unit * 3 - 1] = '\n'; // splits [0,2100): run [192,2100) >= 1024 -> anchor 3
        window[unit * 5 - 1] = '}';  // splits [192,2100): run [320,2100) >= 1024 -> anchor 5
        auto anchors = course_layout_v2_region_anchors(window, unit, 1024);
        check(anchors == std::vector<std::size_t>({3, 5, 33}), "anchors: run ends + line/record ends");
        for (std::size_t k : anchors) check(k > 0 && k * unit < window.size(), "anchor in range");
        // a window of one unit has no interior boundary
        Bytes single(unit, 'x');
        check(course_layout_v2_region_anchors(single, unit, 1024).empty(), "single unit window");
        // uniform repeated bytes: run ends at 0 and size -> no interior anchor
        Bytes uniform(unit * 4, 0xAB);
        check(course_layout_v2_region_anchors(uniform, unit, 1024).empty(), "run at both window ends");
        // no long run and no line/record bytes -> no anchors
        Bytes plain(unit * 4, 'a');
        check(course_layout_v2_region_anchors(plain, unit, 1024).empty(), "no anchors for plain bytes");
    }

    // ---- 3. small-file group anchors: shared 16-byte prefix proposes a cut ----
    {
        Bytes a(32, 'a'), b(32, 'a');
        check(course_layout_v2_group_anchors({a, b}) == std::vector<std::size_t>({1}), "shared prefix");
        b[15] = 'z';
        check(course_layout_v2_group_anchors({a, b}).empty(), "prefix differs at byte 15");
        Bytes short_a(8, 'a'), short_b(8, 'a');
        check(course_layout_v2_group_anchors({short_a, short_b}).empty(), "short samples ignored");
    }

    // ---- 4. baseline edge is kept even when incomingLimit == 0; margin gates adoption ----
    {
        // 3 units, 1 byte each. u0 prefers g0 (0.01 vs 1.0), u2 prefers g1 (1.0 vs 0.01);
        // u1 is neutral (0.5/0.5). baseline = {3}: g0=1.51, g1=1.51.
        // splits {1,3} and {2,3} both cost 0.52; tie -> earlier predecessor {1,3}.
        const std::vector<std::uint64_t> bytes{1, 1, 1};
        const std::vector<std::vector<double>> rate{
            {0.01, 1.0}, {0.5, 0.5}, {1.0, 0.01}};
        const std::vector<double> fixed{0.0, 0.0};
        const std::vector<std::size_t> cp{1, 2};
        const std::vector<std::size_t> baseline{3};

        auto cfg = zero_margin();
        cfg.incomingLimit = 8;
        auto r = course_layout_v2_solve(bytes, rate, fixed, cp, {}, baseline, 100, cfg);
        check(near(r.baseline_cost, 1.51), "baseline cost");
        check(near(r.best_cost, 0.52), "best cost");
        check(r.adopted, "saving adopted with zero margin");
        check(r.ends == std::vector<std::size_t>({1, 3}), "tie -> earlier predecessor");
        check(near(test_partition_cost(r.ends, bytes, rate, fixed, 100), 0.52), "ends cost");
        check(r.graphs.size() == r.ends.size(), "argmin graphs per segment");

        // same instance with a 10 B margin: predicted saving 1.51-0.52=0.99 < 10 -> keep baseline
        auto marg = cfg;
        marg.marginBytes = 10.0;
        auto rm = course_layout_v2_solve(bytes, rate, fixed, cp, {}, baseline, 100, marg);
        check(near(rm.best_cost, 0.52), "best cost still recorded");
        check(!rm.adopted && rm.ends == baseline, "margin rejects adoption");
        check(near(rm.baseline_cost, 1.51), "baseline kept");

        // incomingLimit == 0: no extra edges; only the baseline edge 0->3 remains.
        auto limit0 = cfg;
        limit0.incomingLimit = 0;
        auto r0 = course_layout_v2_solve(bytes, rate, fixed, cp, {}, baseline, 100, limit0);
        check(near(r0.best_cost, 1.51) && near(r0.baseline_cost, 1.51), "limit 0 reaches baseline only");
        check(!r0.adopted && r0.ends == baseline, "limit 0 keeps baseline");

        // cap smaller than the baseline segment: the baseline edge is infeasible,
        // but a feasible split still wins on the estimate -> adopted ends must
        // respect the cap. (Real callers only pass a feasible baseline.)
        auto smallcap = cfg;
        auto rcap = course_layout_v2_solve(bytes, rate, fixed, cp, {}, baseline, 2, smallcap);
        check(rcap.adopted && rcap.ends == std::vector<std::size_t>({1, 3}), "cap-forced split");
        bool okcap = false;
        const double ccap = test_partition_cost(rcap.ends, bytes, rate, fixed, 2, &okcap);
        check(okcap && near(ccap, rcap.best_cost), "cap-forced plan is feasible");
    }

    // ---- 5. tie: equal estimated cost keeps fewer segments ----
    {
        // Two units, identical preferred graph; any split costs the same as one
        // segment when fixed == 0. With baseline {2} and boundary 1, saving is 0,
        // so the plan is rejected (baseline retained).
        const std::vector<std::uint64_t> bytes{10, 10};
        const std::vector<std::vector<double>> rate{{0.1}, {0.1}};
        const std::vector<double> fixed{0.0};
        auto cfg = zero_margin();
        auto r = course_layout_v2_solve(bytes, rate, fixed, {1}, {}, {2}, 100, cfg);
        check(near(r.best_cost, 2.0) && near(r.baseline_cost, 2.0), "tie cost");
        check(!r.adopted && r.ends == std::vector<std::size_t>({2}), "tie keeps baseline");
    }

    // ---- 6. n == 0 is a harmless no-op ----
    {
        auto r = course_layout_v2_solve({}, {}, {1.0}, {}, {}, {}, 100, CourseLayoutV2Config{});
        check(!r.adopted && r.ends.empty() && r.best_cost == 0.0, "empty input");
    }

    // ---- 7. brute-force cross-check: up to 12 units, 400 random instances ----
    std::mt19937_64 rd(0x5eed1234u);
    std::size_t cases = 0;
    for (int t = 0; t < 400; ++t) {
        const std::size_t n = 1 + rd() % 12;
        const std::size_t K = 1 + rd() % 3;
        std::vector<std::uint64_t> bytes(n);
        std::uint64_t maxb = 0;
        for (auto& b : bytes) { b = 1 + rd() % 4096; maxb = std::max(maxb, b); }
        const std::uint64_t cap = maxb + rd() % (maxb * 2 + 1);
        std::vector<std::vector<double>> rate(n, std::vector<double>(K));
        for (auto& row : rate)
            for (auto& v : row) v = double(rd() % 1000) / 1000.0 * 1.2;
        std::vector<double> fixed(K);
        for (auto& f : fixed) f = double(rd() % 400) / 2.0;

        std::vector<std::size_t> interior, change, anchor;
        for (std::size_t k = 1; k < n; ++k)
            if (rd() % 3 == 0) interior.push_back(k);
        for (std::size_t k : interior) {
            if (rd() % 2) change.push_back(k);
            else anchor.push_back(k);
        }
        // capacity greedy baseline (each unit fits because cap >= maxb)
        std::vector<std::size_t> baseline;
        {
            std::uint64_t acc = 0;
            for (std::size_t k = 0; k < n; ++k) {
                if (acc != 0 && acc + bytes[k] > cap) { baseline.push_back(k); acc = 0; }
                acc += bytes[k];
            }
            baseline.push_back(n);
        }
        auto cfg = (rd() % 2) ? zero_margin() : CourseLayoutV2Config{};
        cfg.incomingLimit = n + 1;  // keep every candidate edge for the exhaustive comparison

        auto r = course_layout_v2_solve(bytes, rate, fixed, change, anchor, baseline, cap, cfg);
        std::vector<std::size_t> bounds{0};
        for (std::size_t k : interior) bounds.push_back(k);
        for (std::size_t k : baseline)
            if (k > 0 && k < n) bounds.push_back(k);
        bounds.push_back(n);
        std::sort(bounds.begin(), bounds.end());
        bounds.erase(std::unique(bounds.begin(), bounds.end()), bounds.end());
        const double bf = brute_force(bounds, bytes, rate, fixed, cap);
        if (std::isfinite(bf)) {
            check(near(r.best_cost, bf), "best_cost == brute force");
        } else {
            check(!std::isfinite(r.best_cost), "brute inf -> dp inf");
        }
        bool base_ok = false;
        const double bcost = test_partition_cost(baseline, bytes, rate, fixed, cap, &base_ok);
        check(base_ok && near(r.baseline_cost, bcost), "baseline cost");
        const double margin = std::max(cfg.marginBytes, cfg.marginRate * bcost);
        const bool expect_adopt = std::isfinite(bf) && (bf + margin < bcost);
        check(r.adopted == expect_adopt, "adopt rule matches brute force");
        if (r.adopted) {
            bool ok = false;
            const double c = test_partition_cost(r.ends, bytes, rate, fixed, cap, &ok);
            check(ok && near(c, bf), "adopted ends cost == brute force");
            check(!r.ends.empty() && r.ends.back() == n, "adopted ends terminate at n");
            check(r.graphs.size() == r.ends.size(), "graph count");
        } else {
            check(r.ends == baseline, "rejected keeps baseline ends");
        }
        ++cases;
    }

    std::cout << "course layout v2: hand examples (change points, anchors, baseline, limit, margin, tie) and "
              << cases << " brute-force cross checks (n<=12) passed\n";
    return 0;
}
