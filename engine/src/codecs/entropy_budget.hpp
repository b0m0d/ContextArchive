#pragma once

namespace ac {
// An archive worker already occupies its own thread. Only the caller
// processing a standalone chunk may lend spare threads to its rANS lanes.
inline thread_local int entropy_threads=1;
class EntropyBudget {
    int saved_;
public:
    explicit EntropyBudget(int count):saved_(entropy_threads) { entropy_threads=count; }
    EntropyBudget(const EntropyBudget&)=delete;
    EntropyBudget& operator=(const EntropyBudget&)=delete;
    ~EntropyBudget() { entropy_threads=saved_; }
};
}
