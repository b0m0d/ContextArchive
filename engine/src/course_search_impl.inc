// course_search_impl.inc — v2 adaptive course search and policy dispatcher.
//
// Included by compressor.cpp after course_search_legacy.inc. The original
// implementation stays intact as course_compress_legacy(); it is selected by
// --course-search-policy legacy, by every non-adaptive strategy and whenever
// split_width is set (the lane sampler has not been ported to v2 yet).
// No on-disk format, codec or decoder is touched.
//
// v2 changes, in the order of the design note:

//   C1 fixed/variable projection: LZ77H's 325-byte frame header and rANS v2's
//      symbol table are charged once; only the variable part grows with block
//      length. Two disjoint training views are encoded separately (never
//      concatenated for coding) so no artificial LZ match crosses a boundary.
//   C2 sample plan decoupled from max_probes: contiguous train/valid views,
//      still bounded by probe_bytes and max_probes.
//   C3 terminal-family coverage: store and the exact plain-LZ guard are not
//      retried; endpoint trials round-robin terminal families over the best
//      prefixes first; review keeps one candidate per terminal family.
//   D  shared work ledger (sample/transform/full/verify bytes), early exit when
//      projected saving is gone, one deferred decode verification of the winner.
//
// trace event kinds remain begin/plan/full/trial/expand/keep/prune/review/selected.
// probes/probe_bytes retain the legacy meaning (sample trial calls/bytes,
// including review). The new full_bytes/transform_bytes/verify_bytes/work_bytes
// account for every other execution so nothing is hidden from the ledger.
namespace ac {
namespace {
namespace search_v2 {

struct ProbePlan {
    bool direct_only = true;
    std::size_t train = 0, valid = 0;
    unsigned calls = 0, reviews = 0;
};

struct SampleViews {
    std::vector<Bytes> train, valid;
};

struct StageCache {
    std::vector<std::unique_ptr<PrefixEncodeCache>> train, valid;
};

struct Trial {
    GraphChain graph;
    std::string id, family;
    unsigned depth = 0;
    double train_est = 0, valid_est = 0;
    bool reviewed = false;
};

// Projection is a ranking signal, not a bound. On the acceptance C fixture
// (two 11.5 KiB text clusters in one solid group) delta1->lz77h was projected
// 1,183 B while the actual full-block cost was 604 B (a 36% win), so a strict
// point-estimate early exit missed it. Only stop when the estimate is worse
// than the incumbent by this slack; `--course-no-early-exit` turns it off.
constexpr double kEarlyExitSlack = 1.5;

std::size_t align_down_v(std::size_t value, std::size_t align) {
    return align ? value - value % align : value;
}

std::size_t gcd_v(std::size_t a, std::size_t b) {
    while (b) { const std::size_t t = a % b; a = b; b = t; }
    return a;
}

std::size_t lcm_v(std::size_t a, std::size_t b) {
    if (!a || !b) return a ? a : b;
    return a / gcd_v(a, b) * b;
}

// Align contiguous views to every sampled transform's lag/lane so a sample
// keeps the same phase relationship as the full block.
std::size_t sample_alignment(const CourseSearchConfig& c) {
    std::size_t a = c.split_width ? c.split_width : 1;
    for (const auto& text : c.transforms) {
        const auto nodes = parse_chain(text);
        if (nodes.size() != 1) continue;
        const auto& n = nodes.front();
        long long need = 1;
        if (n.codec == "delta.v1") need = n.params.get_int("width", 1);
        else if (n.codec == "stride.v1") need = n.params.get_int("lag", 4);
        else if (n.codec == "bitshuffle.v1") need = n.params.get_int("block", 16);
        else if (n.codec == "wordplane.v1") need = n.params.get_int("width", 2);
        if (need > 1 && need <= 4096) a = lcm_v(a, static_cast<std::size_t>(need));
    }
    if (!a || a > 4096) a = 1;
    return a;
}

ProbePlan make_probe_plan(const CourseSearchConfig& c, std::size_t N, std::size_t align) {
    ProbePlan p;
    if (!c.max_probes || !c.probe_bytes || N == 0) return p;
    std::size_t train = 0, valid = 0;
    if (c.sample_plan) {
        train = align_down_v(std::min<std::size_t>(8192, N / 4), align);
        valid = align_down_v(std::min<std::size_t>(4096, N / 8), align);
        if (train < 2048 || valid == 0) return p;
    } else {
        // Legacy sample construction for the ablation ladder: the old 1/12
        // probe byte cap and the old max_probes divisor still apply.
        const std::uint64_t bytecap = std::min<std::uint64_t>(c.probe_bytes, N / 12);
        const auto n = std::min<std::uint64_t>({std::uint64_t(2048), std::uint64_t(N / 5),
                    bytecap / std::max(1u, c.max_probes)});
        train = valid = align_down_v(static_cast<std::size_t>(n), align);
        if (train == 0) return p;
    }
    if (!c.independent_review) {
        const auto calls = std::min<std::uint64_t>(c.max_probes, c.probe_bytes / train);
        if (!calls) return p;
        p.direct_only = false; p.train = train; p.valid = valid;
        p.calls = static_cast<unsigned>(calls); p.reviews = 0;
        return p;
    }
    // Review quota is part of the same call/byte cap, as in the design note.
    for (unsigned r = 3; r >= 1; --r) {
        if (c.max_probes <= r) continue;
        if (c.probe_bytes < train + std::uint64_t(r) * valid) continue;
        const auto calls = std::min<std::uint64_t>(c.max_probes - r,
                (c.probe_bytes - std::uint64_t(r) * valid) / train);
        if (calls < r) continue;
        p.direct_only = false; p.train = train; p.valid = valid;
        p.calls = static_cast<unsigned>(calls); p.reviews = r;
        return p;
    }
    return p;
}

SampleViews build_views(ByteView raw, const ProbePlan& p, const CourseSearchConfig& c, std::size_t align) {
    SampleViews v;
    const std::size_t N = raw.size();
    if (c.sample_plan) {
        std::size_t t1 = align_down_v(p.train / 2, align);
        if (t1 == 0) t1 = p.train;
        const std::size_t t2 = p.train - t1;
        const std::size_t p1 = align_down_v(N / 4, align);
        const std::size_t q2 = align_down_v(N * 3 / 4, align);
        const std::size_t p2 = q2 >= t2 ? q2 - t2 : 0;
        if (t1 && p1 + t1 <= N) v.train.emplace_back(raw.begin() + p1, raw.begin() + p1 + t1);
        if (t2 && p2 + t2 <= N) v.train.emplace_back(raw.begin() + p2, raw.begin() + p2 + t2);
        const std::size_t pv = align_down_v((N - p.valid) / 2, align);
        if (p.valid && pv + p.valid <= N) v.valid.emplace_back(raw.begin() + pv, raw.begin() + pv + p.valid);
    } else {
        // Legacy 3-span concatenated train sample and 2-quarter validation
        // sample, re-aligned to the block's sample phase.
        const std::size_t n = p.train;
        Bytes tr; tr.reserve(n);
        for (unsigned i = 0; i < 3; ++i) {
            const std::size_t len = n * (i + 1) / 3 - n * i / 3;
            std::size_t pos = i == 0 ? 0 : (i == 1 ? (N - len) / 2 : N - len);
            pos -= pos % align;
            if (pos + len > N) pos = N - len;
            tr.insert(tr.end(), raw.begin() + pos, raw.begin() + pos + len);
        }
        v.train.push_back(std::move(tr));
        Bytes va; va.reserve(n);
        for (unsigned i = 0; i < 2; ++i) {
            const std::size_t len = n * (i + 1) / 2 - n * i / 2;
            std::size_t pos = (i ? 3 : 1) * (N / 4) - len / 2;
            pos -= pos % align;
            if (pos + len > N) pos = N - len;
            va.insert(va.end(), raw.begin() + pos, raw.begin() + pos + len);
        }
        v.valid.push_back(std::move(va));
    }
    return v;
}

// Exact, constant part of the terminal frame. LZ77H: 1+4+2+286+2+30 = 325.
// rANS v2: 4-byte raw size + 2-byte symbol count + 3 bytes per symbol table
// entry, then four 32-bit states (16 bytes) — the table and states are charged
// once as `fixed`. On constant data this matters: a 19 KB all-zero block and
// an 8 KB all-zero sample both encode to 25 bytes, so the old whole-data
// scaling overestimated rANS by ~24x.
std::uint64_t terminal_fixed_bytes(const GraphNode& terminal, ByteView data) {
    if (terminal.codec == "lz77h.v1") return data.size() >= 325 ? 325 : 0;
    if (terminal.codec == "rans.v2") {
        if (data.size() >= 6) {
            const std::uint64_t count = std::uint64_t(data[4]) | (std::uint64_t(data[5]) << 8);
            if (count <= 256) {
                const std::uint64_t fixed = 22 + 3 * count;
                if (fixed <= data.size()) return fixed;
            }
        }
        return 0;
    }
    return 0;
}

// Project encoded sample views to the full block. The fixed header is paid
// once; the variable bytes grow in proportion to the block. Without the fixed
// model the legacy whole-data scaling is used (ablation C1).
double project_cost(const GraphChain& graph, const std::vector<ChainEncodeResult>& zs,
                    const std::vector<Bytes>& views, std::size_t block_bytes, bool fixed_cost_model) {
    std::uint64_t overhead = graph_entry_bytes(graph);
    if (!zs.empty()) overhead += zs.front().total_metadata_bytes + 4 * zs.front().node_metadata.size();
    std::uint64_t input = 0;
    for (const auto& v : views) input += v.size();
    if (!input) return double(overhead);
    if (fixed_cost_model) {
        const auto fixed = terminal_fixed_bytes(graph.back(), zs.front().data);
        long double variable = 0;
        for (const auto& z : zs) variable += z.data.size() > fixed ? z.data.size() - fixed : 0;
        return double(fixed) + double(variable * static_cast<long double>(block_bytes) /
                                       static_cast<long double>(input)) + double(overhead);
    }
    long double whole = 0;
    for (const auto& z : zs) whole += z.data.size();
    return double(whole * static_cast<long double>(block_bytes) /
                  static_cast<long double>(input)) + double(overhead);
}

// Prefix ranking proxy (kept from the legacy search; it only orders trial
// opportunities, it never decides by itself). The two views are concatenated
// for statistics only here, never for a codec input.
double prefix_proxy(const std::vector<ChainEncodeResult>& zs, const std::vector<Bytes>& views,
                    std::uint64_t overhead, unsigned depth) {
    std::size_t total = 0;
    for (const auto& v : views) total += v.size();
    Bytes src, out;
    src.reserve(total); out.reserve(total);
    for (std::size_t i = 0; i < views.size(); ++i) {
        src.insert(src.end(), views[i].begin(), views[i].end());
        out.insert(out.end(), zs[i].data.begin(), zs[i].data.end());
    }
    return course_rank(ByteView(src), ByteView(out), overhead, depth);
}

std::string family_of(const GraphNode& terminal) {
    if (terminal.codec.rfind("rans.", 0) == 0) return "rans";
    if (terminal.codec == "huffman.byte.v1") return "huffman";
    return terminal.codec;
}

std::vector<ChainEncodeResult> encode_views(const GraphChain& g, const std::vector<Bytes>& views,
        const std::vector<std::unique_ptr<PrefixEncodeCache>>& caches) {
    std::vector<ChainEncodeResult> zs;
    zs.reserve(views.size());
    for (std::size_t i = 0; i < views.size(); ++i) {
        zs.push_back(i < caches.size() && caches[i]
            ? encode_chain_cached(g, views[i], *caches[i])
            : encode_chain(g, views[i]));
    }
    return zs;
}

BlockCompressResult course_compress_v2(ByteView raw, const PlannerConfig& cfg,
                                        std::optional<std::uint64_t> stable_block_id) {
    const auto& c = cfg.course;
    validate_course_search(c);
    const auto transforms = course_domain(c.transforms, false);
    const auto terminals = course_domain(c.terminals, true);
    const std::size_t N = raw.size();
    const GraphChain store{GraphNode("store.v1")};

    BlockCompressResult out;
    out.features.size = N;
    out.chain = store;

    // A trace needs a stable block key. Without trace the in-block cache uses
    // per-view object identity + range only: no whole-block SHA is computed.
    std::string key;
    if (c.trace) key = sha256_hex(sha256(raw));
    static std::atomic<std::uint64_t> next_block_v2{0};
    const std::uint64_t bid = c.trace
        ? (stable_block_id ? *stable_block_id : next_block_v2.fetch_add(1, std::memory_order_relaxed))
        : 0;

    std::uint64_t expanded = 0, probes = 0, probe_bytes = 0;
    std::uint64_t full_calls = 0, full_bytes = 0, transform_bytes = 0;
    std::uint64_t verify_calls = 0, verify_bytes = 0;
    std::uint64_t cache_hits = 0;
    std::uint64_t sample_train = 0, sample_valid = 0, sample_reviews = 0;
    bool complete = false;

    auto id = [](const GraphChain& g) { return g.empty() ? std::string("root") : chain_to_text(g); };
    auto emit = [&](std::string kind, const GraphChain& g, const GraphChain& parent,
                    std::string why, std::uint64_t cost = 0) {
        if (!c.trace) return;
        CourseSearchEvent e;
        e.block_key = key; e.kind = std::move(kind);
        e.state_id = id(g); e.parent_id = id(parent); e.reason = std::move(why);
        e.cost = cost; e.expanded = expanded; e.probes = probes; e.probe_bytes = probe_bytes;
        e.cache_hits = cache_hits; e.complete = complete; e.block_id = bid;
        e.full_calls = full_calls; e.full_bytes = full_bytes; e.transform_bytes = transform_bytes;
        e.verify_calls = verify_calls; e.verify_bytes = verify_bytes;
        e.work_bytes = probe_bytes + full_bytes + transform_bytes + verify_bytes;
        e.sample_train = sample_train; e.sample_valid = sample_valid; e.sample_reviews = sample_reviews;
        c.trace(e);
    };

    auto bytes_of = [](const GraphChain& g, const ChainEncodeResult& z) {
        return std::uint64_t(z.data.size()) + z.total_metadata_bytes +
               4 * z.node_metadata.size() + graph_entry_bytes(g);
    };

    emit("begin", {}, {}, c.kind);

    // Exact Store price without encoding or copying while it is only fallback.
    const std::uint64_t store_cost = std::uint64_t(N) + 4 + graph_entry_bytes(store);
    std::uint64_t best_cost = store_cost;
    GraphChain best_chain = store;
    bool best_is_store = true;
    std::optional<ChainEncodeResult> best_encoded;

    if (!c.max_probes || !c.probe_bytes || N == 0) {
        out.chain = store;
        out.payload.assign(raw.begin(), raw.end());
        out.metadata.assign(1, Bytes{});
        emit("selected", store, {}, "budget_fallback", store_cost);
        return out;
    }

    auto verify_chain = [&](const GraphChain& g, const ChainEncodeResult& z) {
        auto restored = decode_chain(g, z.data, z.node_metadata);
        ++verify_calls; verify_bytes += restored.size();
        if (restored.size() != N || !std::equal(restored.begin(), restored.end(), raw.begin()))
            fail("Course endpoint failed native round trip");
    };

    // Plain-LZ guard: one full encode, exact incumbent. It is not a probe.
    std::set<std::string> guard_ids;
    bool old_guard=false;
    for (const auto& terminal : terminals) {
        const bool mature=terminal.codec=="zstd.v1" || terminal.codec=="lzma2.xz.v1";
        if (!mature && (terminal.codec!="lz77h.v1" || old_guard)) continue;
        if (!mature) old_guard=true;
        GraphChain guard_chain{terminal};
        guard_ids.insert(chain_to_text(guard_chain));
        check_deadline(cfg.deadline);
        auto z = encode_chain(guard_chain, raw);
        const auto gcost = bytes_of(guard_chain, z);
        ++full_calls; full_bytes += N;
        emit("full", guard_chain, {}, mature?"plain_mature_guard":"plain_lz_guard", gcost);
        if (!c.deferred_verify) verify_chain(guard_chain, z);
        if (gcost < best_cost) {
            best_cost = gcost; best_chain = guard_chain; best_is_store = false;
            best_encoded = std::move(z);
        }
    }

    const std::size_t align = sample_alignment(c);
    const ProbePlan plan = make_probe_plan(c, N, align);

    auto finalize = [&](const GraphChain& chain, ChainEncodeResult z, bool is_store, bool do_verify) {
        if (!is_store && do_verify) verify_chain(chain, z);
        out.chain = chain;
        out.payload = std::move(z.data);
        out.metadata = std::move(z.node_metadata);
    };
    auto finish_store = [&]() {
        ChainEncodeResult z;
        z.data.assign(raw.begin(), raw.end());
        z.node_metadata.assign(1, Bytes{});
        return z;
    };
    auto page_out_chain = [&]() {
        if (best_is_store) return std::string("store_guard");
        if (guard_ids.count(chain_to_text(best_chain)))
            return std::string(best_chain.front().codec=="lz77h.v1"?"plain_lz_guard":"plain_mature_guard");
        return std::string("measured");
    };

    if (plan.direct_only) {
        // Short blocks (train < 2 KiB, i.e. N < 8 KiB): extrapolating a tiny
        // sample is not credible. A bounded whole-block comparison of up to
        // two non-baseline terminal families is cheap and catches cases such
        // as a 400-byte file where rANS beats both Store and plain LZ.
        if (N <= 8192 && c.probe_bytes >= N) {
            unsigned direct_trials = 0;
            for (const auto& term : terminals) {
                if (term.codec == "store.v1") continue;
                GraphChain g{term};
                if (guard_ids.count(chain_to_text(g))) continue;
                if (direct_trials >= 2) break;
                check_deadline(cfg.deadline);
                auto z = encode_chain(g, raw);
                const auto cost = bytes_of(g, z);
                ++full_calls; full_bytes += N; ++direct_trials;
                emit("full", g, {}, "short_direct", cost);
                if (cost < best_cost) {
                    best_cost = cost; best_chain = g; best_is_store = false;
                    best_encoded = std::move(z);
                }
            }
        }
        if (best_is_store) {
            finalize(best_chain, finish_store(), true, false);
            emit("selected", out.chain, {}, "store_guard", best_cost);
        } else {
            finalize(best_chain, std::move(*best_encoded), false, c.deferred_verify);
            emit("selected", out.chain, {}, page_out_chain(), best_cost);
        }
        return out;
    }

    const SampleViews views = build_views(raw, plan, c, align);
    sample_train = plan.train; sample_valid = plan.valid;

    StageCache cache;
    if (c.prefix_cache) {
        auto add = [&](std::vector<std::unique_ptr<PrefixEncodeCache>>& dst, std::size_t bytes) {
            PrefixCacheConfig pc;
            pc.executor_version = "course-v2/internal";
            // The prefix cache lives inside this one block invocation. Each
            // view owns its cache object, so identity + range is the token and
            // no whole-block SHA-256 is needed for an in-block cache.
            pc.input_sha256 = "local-token";
            pc.input_begin = 0; pc.input_end = bytes;
            pc.max_depth = std::max<std::size_t>(1, c.depth);
            pc.max_entries = 128; pc.max_bytes = 1u << 20;
            dst.push_back(std::make_unique<PrefixEncodeCache>(pc));
        };
        for (const auto& v : views.train) add(cache.train, v.size());
        for (const auto& v : views.valid) add(cache.valid, v.size());
    }
    auto refresh_cache_hits = [&]() {
        std::uint64_t h = 0;
        for (const auto& p : cache.train) h += p->stats().hits;
        for (const auto& p : cache.valid) h += p->stats().hits;
        cache_hits = h;
    };
    auto encode_train = [&](const GraphChain& g) { return encode_views(g, views.train, cache.train); };
    auto encode_valid = [&](const GraphChain& g) { return encode_views(g, views.valid, cache.valid); };

    emit("plan", {}, {}, "calls=" + std::to_string(plan.calls) + ",reviews=" + std::to_string(plan.reviews) +
         ",train=" + std::to_string(plan.train) + ",valid=" + std::to_string(plan.valid) +
         ",align=" + std::to_string(align));

    std::vector<Trial> trials;
    std::map<std::string, std::size_t> trial_pos;
    const std::string store_id = chain_to_text(store);

    auto trial_train = [&](const GraphChain& g, const GraphChain& parent, unsigned depth, const char* phase) -> bool {
        const std::string gid = chain_to_text(g);
        if (trial_pos.count(gid)) return true;
        if (gid == store_id || guard_ids.count(gid)) return true;  // exact full result already known
        if (probes >= plan.calls || probe_bytes + plan.train > c.probe_bytes) return false;
        check_deadline(cfg.deadline);
        auto zs = encode_train(g);
        refresh_cache_hits();
        const auto est = project_cost(g, zs, views.train, N, c.fixed_cost_model);
        ++probes; probe_bytes += plan.train;
        Trial t;
        t.graph = g; t.id = gid; t.family = family_of(g.back()); t.depth = depth; t.train_est = est;
        trial_pos[gid] = trials.size();
        trials.push_back(std::move(t));
        emit("trial", g, parent, phase, static_cast<std::uint64_t>(std::llround(est)));
        return true;
    };

    // Root terminals: skip store and the exact plain-LZ guard result.
    for (const auto& term : terminals) {
        GraphChain g{term};
        if (!trial_train(g, {}, 0, "sample")) break;
    }

    std::vector<GraphChain> frontier;
    frontier.push_back({});
    bool stop_due_to_budget = false;
    for (unsigned d = 1; d <= c.depth && probes < plan.calls; ++d) {
        if (frontier.empty()) break;
        struct Ranked { GraphChain graph; double rank; };
        std::vector<Ranked> ranked;
        for (const auto& parent : frontier) {
            for (const auto& op : transforms) {
                if (expanded >= c.max_expansions) { stop_due_to_budget = true; break; }
                GraphChain g = parent; g.push_back(op);
                check_deadline(cfg.deadline);
                auto zs = encode_train(g);
                refresh_cache_hits();
                ++expanded; transform_bytes += plan.train;
                const std::uint64_t overhead = zs.empty() ? 0 :
                    zs.front().total_metadata_bytes + 4 * zs.front().node_metadata.size();
                const double r = prefix_proxy(zs, views.train, overhead, d);
                emit("expand", g, parent, "legal");
                ranked.push_back({g, r});
            }
            if (expanded >= c.max_expansions) break;
        }
        if (ranked.empty()) break;
        std::stable_sort(ranked.begin(), ranked.end(), [](const Ranked& a, const Ranked& b) {
            return a.rank != b.rank ? a.rank < b.rank : chain_to_text(a.graph) < chain_to_text(b.graph);
        });
        unsigned w = c.width;
        if (c.dynamic_width) {
            const unsigned remaining = plan.calls > probes ? plan.calls - static_cast<unsigned>(probes) : 1u;
            w = std::min<unsigned>(c.width, std::max<unsigned>(1u, remaining));
        }
        frontier.clear();
        std::set<std::string> picked, families;
        auto take = [&](const Ranked& x) {
            if (frontier.size() >= w) return;
            if (!picked.insert(chain_to_text(x.graph)).second) return;
            frontier.push_back(x.graph);
        };
        if (c.family_reserve) {
            for (const auto& x : ranked) {
                if (frontier.size() >= w) break;
                if (families.insert(x.graph.back().codec).second) take(x);
            }
        }
        for (const auto& x : ranked) {
            if (frontier.size() >= w) break;
            take(x);
        }
        for (const auto& x : ranked) {
            GraphChain parent = x.graph; parent.pop_back();
            const bool kept = picked.count(chain_to_text(x.graph)) != 0;
            emit(kept ? "keep" : "prune", x.graph, parent, kept ? "beam" : "width");
        }

        // One terminal per family (store skipped: exact store fallback known).
        std::vector<GraphNode> family_terms;
        std::set<std::string> seen_family;
        for (const auto& term : terminals) {
            if (term.codec == "store.v1") continue;
            if (seen_family.insert(family_of(term)).second) family_terms.push_back(term);
        }
        struct Endpoint { std::size_t prefix; std::size_t family; };
        std::vector<Endpoint> order;
        for (std::size_t pi = 0; pi < frontier.size(); ++pi)
            for (std::size_t fi = 0; fi < family_terms.size(); ++fi)
                order.push_back({pi, fi});

        const unsigned layers_left = c.depth - d + 1;
        const unsigned remaining = plan.calls > probes ? plan.calls - static_cast<unsigned>(probes) : 0u;
        unsigned layer_allow = remaining;
        if (d < c.depth) layer_allow = (remaining + layers_left - 1) / layers_left;
        unsigned used_this_layer = 0;
        for (const auto& e : order) {
            if (used_this_layer >= layer_allow || probes >= plan.calls) break;
            GraphChain g = frontier[e.prefix];
            g.push_back(family_terms[e.family]);
            if (trial_pos.count(chain_to_text(g))) continue;
            if (!trial_train(g, frontier[e.prefix], d, "sample")) { stop_due_to_budget = true; break; }
            ++used_this_layer;
        }
        if (stop_due_to_budget) break;
        if (used_this_layer == 0) break;
        if (c.early_exit) {
            double best_est = std::numeric_limits<double>::infinity();
            for (const auto& t : trials) best_est = std::min(best_est, t.train_est);
            if (!(best_est < double(best_cost))) break;  // no projected saving -> stop deeper layers
        }
    }

    // ---- review: validation views, terminal-family stratified ----
    std::vector<std::size_t> sorted(trials.size());
    {
        std::size_t k = 0;
        for (std::size_t i = 0; i < trials.size(); ++i) sorted[k++] = i;
    }
    std::stable_sort(sorted.begin(), sorted.end(), [&](std::size_t a, std::size_t b) {
        if (trials[a].train_est != trials[b].train_est) return trials[a].train_est < trials[b].train_est;
        return trials[a].id < trials[b].id;
    });
    std::vector<std::size_t> review_set;
    if (plan.reviews && !trials.empty() && !views.valid.empty()) {
        std::set<std::string> reviewed_families;
        if (c.stratified_review) {
            for (const auto idx : sorted) {
                if (review_set.size() >= plan.reviews) break;
                if (reviewed_families.insert(trials[idx].family).second) review_set.push_back(idx);
            }
        }
        for (const auto idx : sorted) {
            if (review_set.size() >= plan.reviews) break;
            if (std::find(review_set.begin(), review_set.end(), idx) == review_set.end())
                review_set.push_back(idx);
        }
        for (const auto idx : review_set) {
            if (probes >= c.max_probes || probe_bytes + plan.valid > c.probe_bytes) break;
            check_deadline(cfg.deadline);
            auto zs = encode_valid(trials[idx].graph);
            refresh_cache_hits();
            const auto est = project_cost(trials[idx].graph, zs, views.valid, N, c.fixed_cost_model);
            ++probes; probe_bytes += plan.valid; ++sample_reviews;
            trials[idx].valid_est = est;
            trials[idx].reviewed = true;
            emit("review", trials[idx].graph, {}, "disjoint_sample", static_cast<std::uint64_t>(std::llround(est)));
        }
    }

    // ---- finalist: reviewed candidates are directly comparable; if fewer
    // than two reviews completed, fall back to the training ranking rather
    // than letting one validation sample override untested families. ----
    std::size_t reviewed_n = 0;
    for (const auto& t : trials) if (t.reviewed) ++reviewed_n;
    std::size_t best_idx = trials.size();
    double best_est = std::numeric_limits<double>::infinity();
    for (std::size_t idx = 0; idx < trials.size(); ++idx) {
        if (reviewed_n >= 2 && !trials[idx].reviewed) continue;
        const double score = trials[idx].reviewed
            ? 0.5 * (trials[idx].train_est + trials[idx].valid_est) : trials[idx].train_est;
        if (score < best_est || (score == best_est && best_idx < trials.size() && trials[idx].id < trials[best_idx].id)) {
            best_est = score; best_idx = idx;
        }
    }
    bool take_finalist = best_idx < trials.size();
    if (take_finalist && c.early_exit && !(best_est < double(best_cost) * kEarlyExitSlack))
        take_finalist = false;
    if (take_finalist) {
        check_deadline(cfg.deadline);
        auto z = encode_chain(trials[best_idx].graph, raw);
        const auto actual = bytes_of(trials[best_idx].graph, z);
        ++full_calls; full_bytes += N;
        emit("full", trials[best_idx].graph, {}, "sample_finalist", actual);
        if (!c.deferred_verify) verify_chain(trials[best_idx].graph, z);
        if (actual < best_cost) {
            best_cost = actual; best_chain = trials[best_idx].graph; best_is_store = false;
            best_encoded = std::move(z);
        }
    }

    if (best_is_store) {
        finalize(best_chain, finish_store(), true, false);
        emit("selected", out.chain, {}, "store_guard", best_cost);
    } else {
        finalize(best_chain, std::move(*best_encoded), false, c.deferred_verify);
        emit("selected", out.chain, {}, page_out_chain(), best_cost);
    }
    return out;
}

} // namespace search_v2

// Public entry used by compressor.cpp. Legacy stays reachable for replay and
// for strategies/split that v2 does not replace.
BlockCompressResult course_compress(ByteView raw, const PlannerConfig& cfg,
                                    std::optional<std::uint64_t> stable_block_id = std::nullopt) {
    const auto& c = cfg.course;
    if (c.search_version != 2 || c.kind != "adaptive_beam" || c.split_width != 0)
        return course_compress_legacy(raw, cfg, stable_block_id);
    return search_v2::course_compress_v2(raw, cfg, stable_block_id);
}
} // namespace
} // namespace ac
