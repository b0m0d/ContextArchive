#include "ac/unified.hpp"
#include "format_hint.hpp"

#include "ac/archive_cost.hpp"
#include "ac/profile.hpp"
#include "codecs/typed_streams.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <limits>
#include <map>
#include <string>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kSpan = 1024;
constexpr std::size_t kMaxPart = 4096;

struct Policy {
    std::string_view goal;
    bool full_verify = false;

    bool size_first() const { return goal == "size"; }
    bool decode_first() const { return goal == "decode"; }

    // Probe budget is a fraction of the region, capped for latency.  The
    // actual sample width adapts to this budget in probe_and_select.
    std::size_t budget(std::size_t bytes) const {
        return std::min<std::size_t>(bytes / 12, decode_first() ? 40u << 10 : 64u << 10);
    }

    unsigned transform_divisor() const {
        return size_first() ? 32 : decode_first() ? 8 : 16;
    }
};

Route lower(unsigned id, GraphChain chain, Execution mode=Execution::chain) {
    const auto bytes=graph_entry_bytes(chain);
    return {id,std::move(chain),{},bytes,mode};
}

GraphNode terminal(int level) {
    return GraphNode("zstd.v1",CodecParams{{"level",std::to_string(level)}});
}

Route plain(int level,bool sparse=false) {
    return lower(sparse ? 16 : level==1 ? 11 : level==5 ? 1 : 0,
                 {terminal(level)},sparse ? Execution::sparse : Execution::chain);
}

// Generate a program over byte lanes. Width and per-lane transitions are
// inferred independently. No compressor is invoked during this search.
double bits(ByteView s) {
    if (s.empty()) return 0;
    std::array<unsigned,256> hist{};
    for (auto b:s) ++hist[b];
    static const auto table=[] {
        std::array<double,4097> values{};
        for (size_t i=1;i<values.size();++i) values[i]=i*std::log2(double(i));
        return values;
    }();
    double cost=table.at(s.size());
    for (auto n:hist) cost-=table[n];
    return cost;
}

struct Lane {
    Bytes values;
    GraphChain operations;
    double score;
};
Lane search_lane(Bytes raw) {
    Lane best{std::move(raw),{},0};
    best.score=bits(best.values);
    // Beam width two. Differences at independent strides can be composed.
    std::vector<Lane> front{best};
    for (int depth=0;depth<2 && !front.empty();++depth) {
        std::vector<Lane> next;
        for (const auto& prefix:front) for (size_t step:{1u,2u,4u,8u}) {
            Lane trial=prefix;
            for (size_t i=trial.values.size();i-->step;)
                trial.values[i]=uint8_t(trial.values[i]-trial.values[i-step]);
            trial.score=bits(trial.values)+96*(depth+1);
            if (trial.score+prefix.values.size()*0.18>=prefix.score) continue;
            trial.operations.emplace_back("delta.v1",CodecParams{{"width",std::to_string(step)}});
            if (trial.score<best.score) best=trial;
            next.push_back(std::move(trial));
        }
        std::stable_sort(next.begin(),next.end(),[](auto& a,auto& b){return a.score<b.score;});
        if (next.size()>2) next.resize(2);
        front=std::move(next);
    }
    // Entropic lanes may be stored only in the proposed DAG. Validation
    // compares the complete joined graph with the original baseline.
    if (best.operations.empty() && best.score>7.6*best.values.size())
        best.operations.emplace_back("store.v1");
    else best.operations.push_back(terminal(best.score<best.values.size()*4 ? 1 : 3));
    return best;
}

std::string synthesize(ByteView data,size_t lag,uint64_t& profiled) {
    if (data.size()<65536 || lag<2 || lag>256) return {};
    Bytes sample;
    for (size_t part=0;part<3;++part) {
        size_t off=((data.size()-1024)*part/2)&~size_t(7);
        sample.insert(sample.end(),data.begin()+off,data.begin()+off+1024);
    }
    profiled+=sample.size();
    double bound=bits(sample)*0.83;
    std::string selected;
    for (unsigned width:{2u,4u,8u}) {
        if (lag%width) continue;
        std::string ports,tail,ops;
        double score=width*128;
        for (unsigned i=0;i<width && score<bound;++i) {
            Bytes s;
            s.reserve(sample.size()/width);
            for (size_t j=i;j<sample.size();j+=width) s.push_back(sample[j]);
            auto lane=search_lane(std::move(s));
            score+=lane.score;
            auto src="s"+std::to_string(i), dst="d"+std::to_string(i);
            ports+=(i ? "+" : "")+src;
            tail+=(i ? "+" : "")+dst;
            ops+="|"+src+":"+chain_to_text(lane.operations)+":"+dst;
        }
        if (score<bound) {
            selected="in:split:"+ports+ops+"|"+tail+":join:out";
            bound=score;
        }
    }
    return selected;
}

void append_transform_paths(ByteView data, bool binary, std::size_t lag, unsigned raw,
                            bool records, const Policy& policy, std::uint64_t& profiled,
                            std::vector<Route>& paths) {
    const std::size_t mid = data.size() / 2, tail = data.size() - kSpan;
    bool planes = binary && (lag || raw >= 65000);
    bool branches = false;
    if (binary && policy.size_first()) {
        // A call or jump followed by a sign-extended offset is stronger
        // evidence than high byte frequency, including headerless code.
        unsigned votes = 0;
        for (std::size_t start : {std::size_t(0), mid, tail}) {
            unsigned hits = 0;
            for (std::size_t i = start; i + 5 <= start + kSpan; ++i)
                hits += ((data[i] & 254) == 232 && (data[i + 4] == 0 || data[i + 4] == 255));
            votes += hits >= 9;
            profiled += kSpan;
        }
        branches = votes >= 2;
    }
    if (planes && (!lag || (!policy.size_first() && lag < 4))) {
        // With no lag signal only 16-bit planes remain. Reject when an
        // order-0 model of their residuals predicts no useful separation.
        std::array<unsigned, 256> bytes{}, low{}, high{};
        for (std::size_t off : {std::size_t(512), mid & ~std::size_t(1), tail & ~std::size_t(1)}) {
            profiled += kSpan;
            auto word = [&](std::size_t at) { return data[at] + 256 * data[at + 1]; };
            int prev = word(off - 2);
            for (std::size_t i = off; i < off + kSpan; i += 2) {
                ++bytes[data[i]];
                ++bytes[data[i + 1]];
                int x = word(i);
                uint16_t diff = uint16_t(x - prev);
                uint16_t z = uint16_t((diff << 1) ^ (0 - (diff >> 15)));
                ++low[z & 255];
                ++high[z >> 8];
                prev = x;
            }
        }
        static const auto costs = [] {
            std::array<double, 3 * kSpan + 1> t{};
            for (std::size_t i = 1; i < t.size(); ++i) t[i] = i * std::log2(double(i));
            return t;
        }();
        double gain = 3 * kSpan;
        for (unsigned i = 0; i < 256; ++i)
            gain += costs[low[i]] + costs[high[i]] - costs[bytes[i]];
        if (gain < 0.2 * 3 * kSpan) planes = false;
    }

    if (branches) paths.push_back(lower(15,{GraphNode("bcj.v1"),terminal(3)}));
    size_t period=lag;
    // Mixed byte lanes can have a strong marginal skew but no dominant
    // difference histogram. Detect a stable byte position across records.
    if (binary && period<2 && data.size()>=(128u<<10)) {
        std::array<unsigned,8> low{};
        for (size_t off:{size_t(0),mid&~size_t(7),tail&~size_t(7)})
            for (size_t i=0;i<kSpan;++i) low[i%8]+=data[off+i]<4;
        profiled+=3*kSpan;
        auto [lo,hi]=std::minmax_element(low.begin(),low.end());
        if (*hi-*lo>180) period=8;
    }
    if (period>=2 && binary && !policy.decode_first() && data.size()>=(128u<<10)) {
        auto program=synthesize(data,period,profiled);
        if (!program.empty()) paths.push_back(lower(20,graph_from_text(program)));
    }
    if (planes) {
        paths.push_back(lower(10,{GraphNode("wordplane.v1"),terminal(1)}));
        if (!policy.decode_first() && lag>=8 && lag%4==0 && lag<=256)
            paths.push_back(lower(10,{GraphNode("wordplane.v1",CodecParams{
                {"width","4"},{"step",std::to_string(lag/4)}}),terminal(1)}));
    }
    if (lag && policy.size_first())
        paths.push_back(lower(9,{GraphNode("stride.v1",CodecParams{{"lag",std::to_string(lag)}}),terminal(3)}));
    if (!binary && records) paths.push_back(plain(1));
}

// The single decision rule for every compiled candidate: encode the baseline
// and candidates on three dispersed training spans, require a goal-dependent
// margin, then confirm the winner on two disjoint validation spans.  Only the
// selected path is encoded on the full block (or consumed from the caller's
// owned buffer).  Budget exhaustion keeps the baseline and never fails the
// compression task.
Selection probe_and_select(ByteView data, std::vector<Route> paths, unsigned divisor,
                           const Policy& policy, UnifiedTrace* trace, std::string_view category,
                           unsigned tolerance_permille = 0, std::size_t cached_base = 0) {
    Selection plan;
    // Balanced/decode compare against Zstd 3. The size goal uses Zstd 5 as
    // its incumbent, so "size" means a real claim against the stronger
    // extreme-compression baseline rather than against level 3.
    auto baseline = plain(policy.size_first() ? 5 : policy.decode_first() ? 1 : 3);
    baseline.graph_bytes = 0;  // the incumbent is not charged as a challenger
    plan.candidates.push_back(std::move(baseline));
    plan.available = 1 + paths.size();
    if (paths.empty()) {
        if (trace) trace->decision = std::string(category) + ".baseline";
        return plan;
    }

    const std::size_t budget = policy.budget(data.size());
    if (trace) trace->probe_budget_bytes = budget;
    // 10 part-sized samples cover baseline/candidate training (3+3) and two
    // disjoint validation spans (2+2).  For 256-480 KiB blocks this shrinks
    // the spans instead of skipping every candidate, removing the old cliff.
    const size_t probes=std::min<size_t>(paths.size(),3);
    const std::size_t part=std::min<std::size_t>(kMaxPart,(budget/(7+3*probes))&~std::size_t(7));
    if (trace) {
        trace->queue.reserve(paths.size());
        for (const auto& path : paths)
            trace->queue.push_back({path.id, chain_to_text(path.chain),
                                    part < 256 ? "no-budget" : "budget-reserve"});
    }
    if (part < 256) {
        if (trace) trace->decision = std::string(category) + ".no-budget";
        return plan;
    }
    std::size_t remaining = budget;
    std::array<std::uint8_t, 3 * kMaxPart> buffer{};
    const bool table=category=="format.columns";
    auto sample = [&](std::size_t count, std::size_t first, std::size_t step) {
        if (table) {
            // Preserve complete records. Splicing unrelated rows invalidates CSV quoting.
            const auto size=count*part;
            auto text=std::string_view(reinterpret_cast<const char*>(data.data()),data.size());
            size_t start=first ? data.size()/2 : 0;
            auto span=text.substr(start,size);
            auto begin=first ? span.find('\n') : 0;
            if (begin==span.npos) return ByteView{};
            if (first) ++begin;
            auto end=span.rfind('\n');
            if(end==span.npos || end+1<=begin || end+1-begin<size/2) return ByteView{};
            return data.subspan(start+begin,end+1-begin);
        }
        for (std::size_t i = 0; i < count; ++i) {
            auto pos = ((data.size() - part) * (first + i * step) / 4) & ~std::size_t(7);
            std::memcpy(buffer.data() + i * part, data.data() + pos, part);
        }
        return ByteView(buffer.data(), count * part);
    };
    auto measure = [&](const Route& route, ByteView view) {
        if (remaining < view.size()) fail("unified probe budget exhausted");
        remaining -= view.size();
        profile::Timer timer(profile::probe);
        if (profile::enabled) profile::probe_bytes += view.size();
        if (trace) {
            ++trace->probe_calls;
            trace->probe_input_bytes += view.size();
        }
        std::size_t encoded_bytes = 0;
#ifdef AC_WITH_ZSTD
        if (route.execution == Execution::text || route.execution == Execution::sparse) {
            // These paths use encoder-only parameter presets. Probe them with
            // the same executor as the final encode, never with a different
            // default Zstd level. An empty sparse frame means Store wins.
            auto tuned = tuned_frame(view, route.chain.back().params, route.execution, nullptr, 0);
            encoded_bytes = tuned.empty() ? view.size() : tuned.size();
        } else
#endif
        {
            try {
                auto encoded = encode_chain(route.chain, view);
                encoded_bytes = encoded.data.size() + encoded.total_metadata_bytes;
            } catch(const Error&) {
                if (!table || (route.id!=6 && route.id!=7)) throw;
                return std::size_t(view.size()*2+1024);
            }
        }
        return encoded_bytes + 4 * route.chain.size() +
               (route.graph_bytes * view.size() + data.size() - 1) / data.size();
    };

    auto train = sample(3, 0, 2);
    if (train.empty()) {
        if (trace) trace->decision="format.columns.incomplete.baseline";
        return plan;
    }
    auto& base = plan.candidates.front();
    if (cached_base) remaining -= train.size();
    const auto normal = cached_base ? cached_base : measure(base, train);
    if (trace) {
        trace->baseline_sample_bytes = normal;
        trace->trials.push_back({base.id, chain_to_text(base.chain), train.size(), normal, 0, false, false});
    }
    const std::size_t margin = std::min(normal, std::max<std::size_t>(48, normal / divisor));
    // A speed-oriented same-backend candidate (fast sparse Zstd 1) may be
    // accepted with a small sample-byte concession, but only when Zstd 3 is
    // already clearly compressing this region. Near-incompressible and
    // weakly-compressing blocks keep the ordinary strict margin; expanding
    // a tiny sample is not evidence that Store is safe for a 1 MiB block.
    const bool tolerant = tolerance_permille && normal * 100 <= train.size() * 95;
    const std::size_t allowance = tolerant ? normal * tolerance_permille / 1000 : 0;
    std::size_t best = normal - margin;
    if (tolerant)
        // Candidate must at least tie the baseline. It gets extra slack only
        // when training proves that Zstd 3 is already compressing well.
        best = std::max(best, normal + allowance + 1);  // bytes <= normal+allowance
    const std::size_t train_bound = best;
    struct Passing {
        Route* route = nullptr;
        std::size_t trial = 0;
        std::size_t bytes = 0;
    };
    std::vector<Passing> passing;
    Route* winner = nullptr;
    std::size_t winner_trial = 0;
    for (auto& path : paths) {
        // Keep enough bytes for baseline and winner on the validation spans.
        if (remaining < 7 * part) break;
        const auto bytes = measure(path, train);
        if (trace) trace->queue[static_cast<std::size_t>(&path - paths.data())].state = "trial";
        const bool passed = bytes < best;
        const bool qualified = bytes < train_bound;
        if (trace) {
            trace->trials.push_back({path.id, chain_to_text(path.chain), train.size(), bytes, 0,
                                     passed, false});
        }
        if (qualified && passing.size() < 3) {
            passing.push_back({&path, trace ? trace->trials.size() - 1 : 0, bytes});
        }
        if (passed) {
            winner = &path;
            best = bytes;
            if (trace) winner_trial = trace->trials.size() - 1;
        }
    }
    if (policy.full_verify && passing.size() >= 2) {
        // Sample ranking between several finalists can reverse on the full
        // block (e.g. two wordplane layouts). Keep the baseline and encode
        // every training-qualified finalist fully; BlockCompressor picks the
        // actual smallest frame. This path is opt-in because it costs extra
        // full encodes only on ambiguous transform blocks.
        std::stable_sort(passing.begin(), passing.end(),
                         [](const Passing& a, const Passing& b) { return a.bytes < b.bytes; });
        for (auto& candidate : passing)
            plan.candidates.push_back(std::move(*candidate.route));
        if (trace) trace->decision = std::string(category) + ".full-guard";
        return plan;
    }
    bool verified = false;
    if (winner) {
        auto verify = sample(2, 1, 2);
        if (verify.empty()) {
            if (trace) trace->decision="format.columns.incomplete.baseline";
            return plan;
        }
        const auto plain = measure(base, verify);
        const auto candidate = measure(*winner, verify);
        const std::size_t verify_allowance = tolerant ? plain * tolerance_permille / 1000 : 0;
        // Strict candidates must confirm a meaningful gain on the disjoint
        // validation spans, not merely win by a few bytes. This rejects
        // 0.3%-style sample false positives (e.g. a wordplane that is bigger
        // on the full POI block) while keeping real 8%+ transforms. Tolerant
        // speed candidates keep their explicit allowance.
        const bool passed = tolerance_permille
            ? candidate <= plain + verify_allowance
            : candidate * 100 < plain * 99;
        if (trace) {
            trace->baseline_validation_bytes = plain;
            trace->trials[winner_trial].validation_bytes = candidate;
            trace->trials[winner_trial].admitted = passed;
        }
        if (passed) {
            plan.preferred = winner->id;
            // A partial row elsewhere can still invalidate a sampled schema.
            // Preserve the direct candidate for fallible parsers and format hints.
            if (category.starts_with("format.") || policy.full_verify)
                plan.candidates.push_back(std::move(*winner));
            else base = std::move(*winner);
            verified = true;
            if (trace) trace->trials[winner_trial].chosen = true;
        }
    }
    if (trace) {
        if (!verified) trace->trials.front().chosen = true;
        trace->decision = std::string(category) + (verified ? ".verified" : ".baseline");
    }
    return plan;
}

}  // namespace

Selection compile_unified(ByteView data, std::string_view goal, UnifiedTrace* trace,
                          bool conservative, bool full_verify) {
    if (goal != "balanced" && goal != "size" && goal != "decode")
        fail("unknown graph goal");
    if (trace) *trace = UnifiedTrace{};
    if (trace) trace->block_bytes = data.size();
    Policy policy{goal};
    policy.full_verify = full_verify;
    std::uint64_t profiled = 0;
    Selection baseline;
    baseline.available = 1;
    auto incumbent = plain(policy.size_first() ? 5 : policy.decode_first() ? 1 : 3);
    incumbent.graph_bytes = 0;  // baseline graph is the cost origin, not an upgrade
    baseline.candidates.push_back(std::move(incumbent));
    if (data.size() < (32u << 10)) {
        if (trace) trace->decision = "small.baseline";
        return baseline;
    }

    auto hint=format_hint::inspect({reinterpret_cast<const char*>(data.data()),data.size()});
    if (hint.kind=="packed" || hint.kind=="pdf" || hint.kind=="sqlite" ||
        (hint.kind=="executable" && !policy.size_first())) {
        if (trace) {
            trace->decision="format."+std::string(hint.kind)+".baseline";
            trace->profile_bytes=64;
        }
        return baseline;
    }
    if (hint.width>1 && hint.length>=data.size()/2) {
        // Graph nodes always process the entire block (including header and tail).
        // Only propose integer word planes when the file's samples are aligned.
        std::vector<Route> paths;
        if ((hint.scalar==2 || hint.scalar==4) && hint.offset%hint.scalar==0)
            paths.push_back(lower(10,{GraphNode("wordplane.v1",CodecParams{
                {"width",std::to_string(hint.scalar)},{"step",std::to_string(hint.width/hint.scalar)}}),terminal(3)}));
        paths.push_back(lower(9,{GraphNode("stride.v1",CodecParams{{"lag",std::to_string(hint.width)}}),terminal(3)}));
        auto plan=probe_and_select(data,std::move(paths),policy.transform_divisor(),policy,trace,
                                   "format."+std::string(hint.kind));
        if(trace) trace->profile_bytes=std::min<size_t>(hint.offset+64,data.size());
        return plan;
    }
    const std::size_t mid = data.size() / 2;
    const std::size_t tail = data.size() - kSpan;

    std::array<unsigned, 513> lengths{};
    std::size_t prev = 0, lines = 0, digits = 0, separators = 0, binary_prefix = 0, dots = 0;
    for (std::size_t i = 0; i < 4096; ++i) {
        binary_prefix += data[i] < 9 || (data[i] > 13 && data[i] < 32);
        digits += typed::digit(data[i]);
        dots += data[i] == '.';
        separators += data[i] == ',' || data[i] == ';' || data[i] == '\t';
        if (data[i] != '\n') continue;
        if (prev && i - prev < lengths.size()) ++lengths[i - prev];
        prev = i;
        ++lines;
    }
    profiled += 4096;
    const std::size_t line = std::max_element(lengths.begin(), lengths.end()) - lengths.begin();

    if (binary_prefix >= 64) {
        unsigned uniform = 0, flat = 0;
        for (std::size_t j = 0; j < 8; ++j) {
            std::array<uint16_t, 256> counts{};
            for (auto c : data.subspan((data.size() - kSpan) * j / 7, kSpan)) ++counts[c];
            profiled += kSpan;
            unsigned ss = 0;
            for (unsigned x : counts) ss += x * x;
            uniform += ss < 4 * (kSpan + 512);
            flat += ss < 5500;
            if (uniform + 7 - j < 6) break;
        }
        if (uniform >= 6) {
            // In the size goal the incumbent is normally Zstd 5. For the
            // extreme flat==8 class, Zstd 5 can lose to Zstd 3 on a full
            // near-incompressible Office block even though it wins on a
            // 12 KiB training sample. This class is small enough that a
            // fixed Zstd 3 baseline is the safe size choice; flat<8 below
            // still uses Zstd 5 when that actually pays.
            if (policy.size_first() && flat == 8 && data.size() <= (1u << 20)) {
                auto z3 = plain(3);
                z3.graph_bytes = 0;
                baseline.candidates.front() = std::move(z3);
                if (trace) {
                    trace->decision = "profile.high-entropy.baseline";
                    trace->profile_bytes = profiled;
                }
                return baseline;
            }
            // A file-level hint (ZIP/Office/compressed container) switches
            // this profile to the conservative calibrated policy below.
            // Other high-entropy files keep the original sparse Zstd 1 fast
            // path: on POI/embedded binaries it was faster and usually
            // smaller, while applying it to compressed containers caused
            // the 19 KiB packages regression.
            if (!conservative && !policy.size_first() && !policy.decode_first() &&
                data.size() <= (1u << 20)) {
                baseline.available = 2;
                baseline.preferred = 16;
                baseline.candidates.front() = plain(1,true);
                if (trace) {
                    trace->profile_bytes = profiled;
                    trace->decision = "profile.high-entropy.sparse";
                }
                return baseline;
            }
            // Keep the original distinction between two very different
            // entropy profiles. `flat==8` is the extreme "no structure at
            // any of eight dispersed windows" class that previously took
            // the anchor->Store shortcut; it uses the Zstd 3 baseline (and
            // only its real full-size guard may choose Store).
            //
            // `flat<8` is the moderately structured high-entropy class
            // (OLE/POI and already-compressed container payloads). A short
            // Zstd 3 baseline sample separates the two subcases:
            //   * sample expands -> the legacy sparse Zstd 1 fast path is
            //     used directly (it was faster and usually smaller there);
            //   * sample compresses -> keep Zstd 3. Letting sparse replace
            //     it on a large-sample win regressed both POI and packages.
            // The baseline sample is counted in profile/probe accounting.
            // Size uses Zstd 5 as its incumbent but must still be allowed to
            // fall back to sparse Zstd 1 on genuinely incompressible data;
            // otherwise its archive could be larger than the balanced goal.
            const bool eligible = flat < 8 && !policy.decode_first() &&
                data.size() <= (1u << 20);
            if (eligible) {
                const std::size_t budget = policy.budget(data.size());
                if (trace) trace->probe_budget_bytes = budget;
                const std::size_t part = std::min<std::size_t>(
                    kMaxPart, (budget / 10) & ~std::size_t(7));
                if (part >= 256) {
                    std::array<std::uint8_t, 3 * kMaxPart> train{};
                    for (std::size_t i = 0; i < 3; ++i) {
                        const auto pos = ((data.size() - part) * (i * 2) / 4) & ~std::size_t(7);
                        std::memcpy(train.data() + i * part, data.data() + pos, part);
                    }
                    const ByteView view(train.data(), 3 * part);
                    profile::Timer timer(profile::probe);
                    if (profile::enabled) profile::probe_bytes += view.size();
                    if (trace) {
                        ++trace->probe_calls;
                        trace->probe_input_bytes += view.size();
                    }
                    const auto base = encode_chain(baseline.candidates.front().chain, view);
                    const std::size_t baseline_sample =
                        base.data.size() + base.total_metadata_bytes + 4;
                    if (trace) trace->baseline_sample_bytes = baseline_sample;
                    if (baseline_sample >= view.size()) {
                        baseline.available = 2;
                        baseline.preferred = 16;
                        baseline.candidates.front() = plain(1,true);
                        if (trace) trace->decision = "profile.high-entropy.sparse";
                        if (trace) trace->profile_bytes = profiled;
                        return baseline;
                    }
                    // Baseline compresses this region. Sparse may compete
                    // only inside a calibrated medium-compression window
                    // (5%–18.5%): there it is a useful fast alternative.
                    // Strongly compressible blocks keep Zstd 3, and weak
                    // ones need the ordinary strict evidence gate.
                    const unsigned tolerance = policy.size_first() ? 0 :
                        (baseline_sample * 200 < view.size() * 163 ? 15 : 0);
                    std::vector<Route> paths{plain(1,true)};
                    auto selected = probe_and_select(data, std::move(paths), 256, policy,
                                                     trace, "profile.high-entropy", tolerance, baseline_sample);
                    if (trace) trace->profile_bytes = profiled;
                    return selected;
                }
            }
            if (trace) {
                trace->decision = "profile.high-entropy.baseline";
            }
            if (trace) trace->profile_bytes = profiled;
            return baseline;
        }
    }
    // Very wide tables have high per-column frame and graph overhead. Retain
    // the faster direct-level comparison for these and decimal-heavy rows.
    const auto prefix=std::string_view(reinterpret_cast<const char*>(data.data()),4096);
    const auto first=prefix.find_first_not_of(" \t\r\n");
    const bool json_like=first!=prefix.npos && (prefix[first]=='{' || prefix[first]=='[');
    if (!json_like && binary_prefix<8 && lines>=8 && separators>=lines && separators<=lines*12 &&
        digits>=256 && dots<lines*2 &&
        data.size()>=(128u<<10) && !policy.decode_first() && table_prefix(data.first(4096))) {
        std::vector<Route> columns;
        for (auto& route:routes(data.first(4096),data.size()))
            if (route.id==6 || route.id==7) columns.push_back(std::move(route));
        if(!columns.empty()){
            auto plan=probe_and_select(data,std::move(columns),policy.transform_divisor(),
                                       policy,trace,"format.columns");
            // Keep a low-level escape route if the full parser rejects an
            // irregular row outside both samples. Never encode it on success.
            if (plan.candidates.size()>1 && separators>=lines*3 && digits>2048 &&
                lengths[line]*10<lines*9) {
                plan.candidates.push_back(plain(1));
                plan.last_on_parse_error=true;
                ++plan.available;
            }
            if(trace) trace->profile_bytes=profiled+8192;
            return plan;
        }
    }
    if (binary_prefix < 16 && lines >= 8 && separators >= lines * 3 && digits > 2048 &&
        (lengths[line] * 10 < lines * 9 || dots >= lines * 3)) {
        std::vector<Route> paths{plain(1)};
        auto selected = probe_and_select(data, std::move(paths), 256, policy, trace, "profile.fast1");
        if (trace) trace->profile_bytes = profiled;
        return selected;
    }
    // Avoid paying for a second frame on long, consistently textual blocks.
    if (binary_prefix < 8 && data.size() >= (256u << 10) &&
        !policy.size_first() && !policy.decode_first() && lengths[line]*10 < lines*9) {
        for (auto offset : {mid, tail}) {
            for (size_t i=0; i<512; ++i) {
                auto c=data[offset+i];
                binary_prefix += c < 9 || (c > 13 && c < 32);
            }
            profiled += 512;
        }
        if (binary_prefix < 8) {
            baseline.candidates.front()=lower(12,{GraphNode("zstd.v1",
                CodecParams{{"level","3"},{"match","5"}})},Execution::text);
            baseline.preferred=12;
            if (trace) {
                trace->profile_bytes=profiled;
                trace->decision="profile.text.baseline";
            }
            return baseline;
        }
    }
    if (binary_prefix < 16 && lines >= 8 && digits < 384 && lengths[line] * 2 < lines) {
        if (trace) {
            trace->profile_bytes = profiled;
            trace->decision = "profile.lines-baseline";
        }
        return baseline;
    }

    auto score = [&](std::size_t lag) {
        profiled += 3 * kSpan;
        std::array<unsigned, 256> hist{};
        for (auto off : {std::size_t(512), mid, tail}) {
            for (std::size_t j = off; j < off + kSpan; ++j)
                ++hist[uint8_t(lag ? data[j] - data[j - lag] : data[j])];
        }
        unsigned sum = 0;
        for (auto x : hist) sum += x * x;
        return sum;
    };
    const auto raw = score(0);
    unsigned best = std::max(160000u, raw + raw / 4);
    std::size_t lag = 0;
    for (std::size_t k : std::array<std::size_t, 9>{1, 2, 3, 4, 8, 12, 16, 32,
                                                     lengths[line] >= 5 ? line : 0}) {
        if (!k) continue;
        auto s = score(k);
        if (s > best) {
            best = s;
            lag = k;
        }
    }
    unsigned controls = 0;
    for (auto off : {mid, tail}) {
        profiled += kSpan;
        for (auto c : data.subspan(off, kSpan)) controls += c < 9 || (c > 13 && c < 32);
    }
    const bool binary = controls > 32;
    // Weak global peaks are often a single header, padding run or a mixed region.
    // Demand residual concentration in two separated windows before a lag proposal.
    if(lag) {
        unsigned votes=0;
        for(auto off:{size_t(512),mid,tail}) {
            std::array<unsigned,256> source{},diff{};
            unsigned a=0,b=0;
            for(size_t i=off;i<off+kSpan;++i) {
                a+=2*source[data[i]]++ + 1;
                b+=2*diff[uint8_t(data[i]-data[i-lag])]++ + 1;
            }
            votes+=b>a+a/8;
            profiled+=kSpan;
        }
        if(votes<2) lag=0;
    }
    if(!binary && !lag && lengths[line]*5<lines*4) {
        if(trace) {trace->decision="profile.irregular.baseline";trace->profile_bytes=profiled;}
        return baseline;
    }
    std::vector<Route> paths;
    append_transform_paths(data, binary, lag, raw, lengths[line] >= 8, policy, profiled, paths);
    auto selected = probe_and_select(data, std::move(paths), policy.transform_divisor(), policy, trace,
                                     "transforms");
    if (trace) trace->profile_bytes = profiled;
    return selected;
}

Selection compile_graph(ByteView input, std::string_view goal) {
    return compile_unified(input, goal);
}


Layout plan_layout(const std::vector<FileSignal>& files,size_t entries,size_t window) {
    Layout plan;
    plan.groups.resize(entries);
    plan.references.resize(entries);
    // The manifest is cheap. Do not reopen files to fingerprint them. Only
    // plausible neighbours are fingerprinted when their bytes arrive.
    std::map<std::string,std::vector<FileSignal>> families;
    for (auto file:files) {
        if (!file.bytes) continue;
        auto& f=file.family;
        for (char& ch:f) if (ch>='A' && ch<='Z') ch+=32;
        if (f==".txt" || f==".html" || f==".htm" || f==".md" || f==".xml") f="@text";
        else if (f==".c" || f==".h" || f==".cpp" || f==".hpp") f="@code";
        families[f].push_back(std::move(file));
    }
    size_t left=64u<<20;
    unsigned group=0;
    for (auto& [key,members]:families) {
        if (members.size()<2) continue;
        ++group;
        size_t small=0;
        for (const auto& m:members) small+=m.bytes<=std::min<size_t>(window,64u<<10);
        // Stable file order within a family preserves source locality.
        if (small>=2) for (const auto& m:members) {
            if (m.bytes<=std::min<size_t>(window,64u<<10) && m.bytes<=left) {
                plan.groups[m.index]=group;
                left-=m.bytes;
            }
        }
        std::stable_sort(members.begin(),members.end(),
                         [](const auto& a,const auto& b){return a.bytes<b.bytes;});
        for (size_t i=1;i<members.size();++i) {
            const auto& a=members[i-1];
            const auto& b=members[i];
            if (a.bytes<65536 || plan.groups[a.index] || plan.groups[b.index]) continue;
            if (b.bytes-a.bytes>std::max<uint64_t>(4096,a.bytes/16)) continue;
            plan.references[a.index]=plan.references[b.index]=true;
            plan.has_references=true;
        }
    }
    return plan;
}

// Bounded change-point DP. The cost of merging tiles is their weighted
// histogram impurity plus a frame penalty per region. Short tails stay with
// their neighbour. The fallback keeps the entire compression window.
std::vector<size_t> plan_regions(ByteView data) {
    constexpr size_t tile=256u<<10;
    if (data.empty()) return {};
    auto format=format_hint::inspect({reinterpret_cast<const char*>(data.data()),data.size()});
    if (format.kind=="packed" || format.width>1) return {data.size()};
    if (data.size()<tile+tile/2 || data.size()>(4u<<20)) return {data.size()};
    const size_t n=(data.size()+tile/2)/tile;
    struct Signal { double uniform,zero,ascii,lag,lag2; };
    std::array<Signal,16> signals{};
    for (size_t i=0;i<n;++i) {
        auto& f=signals[i];
        std::array<unsigned,256> hist{};
        const auto span=std::min(tile,data.size()-i*tile);
        for (size_t offset:{span/4,span*3/4}) {
            auto p=data.data()+i*tile+offset;
            for (size_t j=0;j<256;++j) {
                ++hist[p[j]];
                f.ascii+=p[j]>=32 && p[j]<127;
                f.lag2+=(p[j]==p[std::ptrdiff_t(j)-2])-(p[j]==p[std::ptrdiff_t(j)-1]);
                f.lag+=p[j]==p[std::ptrdiff_t(j)-4];
            }
        }
        unsigned mass=0;
        for (auto x:hist) mass+=x*x;
        f.uniform=mass<1750 ? 1. : 0.;
        f.zero=1.5*hist[0]/512.;
        f.ascii/=512.;
        f.lag/=512.;
        f.lag2/=256.; // alternating byte lanes differ strongly at lag 2
    }
    std::array<double,17> cost{};
    std::array<size_t,17> back{};
    for (size_t end=1;end<=n;++end) {
        cost[end]=1e9;
        double sum[5]{},square=0.;
        for (size_t begin=end;begin-->0;) {
            auto f=signals[begin];
            double values[5]={f.uniform,f.zero,f.ascii,f.lag,f.lag2};
            double norm=0;
            for (int j=0;j<5;++j) {
                sum[j]+=values[j];
                norm+=sum[j]*sum[j];
                square+=values[j]*values[j];
            }
            const double candidate=cost[begin]+0.86+square-norm/(end-begin);
            if (candidate<=cost[end]) {cost[end]=candidate;back[end]=begin;}
        }
    }
    std::vector<size_t> sizes;
    for (size_t e=n;e;e=back[e])
        sizes.push_back((e==n ? data.size() : e*tile)-back[e]*tile);
    std::reverse(sizes.begin(),sizes.end());
    return sizes;
}
}  // namespace ac
