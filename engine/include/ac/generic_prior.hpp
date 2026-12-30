#pragma once

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace ac {

// Encoder-only cross-block memory for the generic search.  It keeps the most
// recent winner for each block size plus the strongest validation candidates
// ("support") from that same completed block.  A later block may offer the
// winner and support first on its disjoint validation window; every chain is
// still materialized, validated and fully inverse-checked on the new block.
// This is a parameter/candidate reuse hint, not a decoder-visible rule.
struct GenericSearchPrior {
    struct Entry {
        std::uint64_t block_bytes = 0;
        std::string ir;                 // most recent confirmed winner
        unsigned hits = 0;              // consecutive wins on this block size
        std::vector<std::string> support; // top validation candidates, winner first
        std::uint32_t structure=0; // encoder-only distributed-window context
    };

    mutable std::mutex mutex;
    std::vector<Entry> entries; // one recent state per observed block size

    // Record a confirmed whole-block winner plus the block's validation
    // shortlist.  Repeating the same chain increments its streak; a different
    // winner starts a new streak.  Support is replaced on every completed
    // search so stale candidates do not accumulate.
    void record(const std::string& ir, std::uint64_t block_bytes,
                const std::vector<std::string>& shortlist = {},std::uint32_t structure=0) {
        std::lock_guard<std::mutex> lock(mutex);
        Entry* target = nullptr;
        for (auto& e : entries) {
            if (e.block_bytes == block_bytes && e.structure == structure) { target = &e; break; }
        }
        if (!target) {
            entries.insert(entries.begin(), Entry{block_bytes, ir, 1, shortlist,structure});
            if (entries.size() > 8) entries.resize(8);
            return;
        }
        const bool reused = std::find(target->support.begin(),
                                      target->support.end(), ir) != target->support.end();
        if (target->ir == ir) ++target->hits;
        else {
            target->ir = ir;
            // Switching to a chain that was already in the previous reused
            // support set continues the fast-path streak; a stranger resets it.
            target->hits = reused ? target->hits + 1 : 1;
        }
        // Keep a bounded union with the previous support so an alternate that
        // briefly drops out of the top validation list can still be retried on
        // later blocks of the same run.
        std::vector<std::string> combined = shortlist;
        for (const auto& old : target->support) {
            if (combined.size() >= 12) break;
            if (std::find(combined.begin(), combined.end(), old) == combined.end())
                combined.push_back(old);
        }
        target->support = std::move(combined);
    }

    // The most recent winner for this block size when it has repeated enough.
    bool front(std::uint64_t block_bytes, unsigned min_hits, std::string& ir,
               unsigned& hits,std::uint32_t structure=0) const {
        std::lock_guard<std::mutex> lock(mutex);
        for (const auto& e : entries) {
            if (e.block_bytes == block_bytes && e.structure == structure && e.hits >= min_hits) {
                ir = e.ir;
                hits = e.hits;
                return true;
            }
        }
        return false;
    }

    // Strongest validation candidates from the last completed search for this
    // block size.  The caller still filters applicability and validation.
    std::vector<std::string> alternates(std::uint64_t block_bytes,std::uint32_t structure=0) const {
        std::lock_guard<std::mutex> lock(mutex);
        for (const auto& e : entries)
            if (e.block_bytes == block_bytes && e.structure == structure) return e.support;
        return {};
    }

    unsigned streak(std::uint64_t block_bytes,std::uint32_t structure=0) const {
        std::lock_guard<std::mutex> lock(mutex);
        for (const auto& e : entries)
            if (e.block_bytes == block_bytes && e.structure == structure) return e.hits;
        return 0;
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex);
        entries.clear();
    }
};

} // namespace ac
