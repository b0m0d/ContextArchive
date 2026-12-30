// Cross-file typed transforms. The outer native manifest owns all names and
// file lengths. transform ids belong to the caller; unrecognized input returns
// false for raw fallback.
#include "ac/xf_typed.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <map>
#include <numeric>
#include <utility>

namespace ac {
namespace xf {
namespace {
constexpr size_t RAW = 64u << 20, FRAME = 192u << 20, FILES = 10000,
                 ROWS = 1u << 22, SEGMENTS = 200000;
void var(Blob &b, size_t n) {
  while (n >= 128) {
    b.push_back(uint8_t((n & 127) | 128));
    n >>= 7;
  }
  b.push_back(uint8_t(n));
}
void bytes(Blob &o, const Blob &b) {
  var(o, b.size());
  o.insert(o.end(), b.begin(), b.end());
}
struct Slice {
  const Blob *buf = nullptr;
  size_t i = 0, end = 0;
  bool more() const { return i < end; }
  bool num(size_t &n) {
    n = 0;
    for (unsigned k = 0; k < sizeof(size_t) * 8; k += 7) {
      if (i == end)
        return false;
      const unsigned v = (*buf)[i++];
      if ((v & 127) > (std::numeric_limits<size_t>::max() >> k))
        return false;
      n |= size_t(v & 127) << k;
      if (!(v & 128))
        return !k || (v != 0);
    }
    return false;
  }
  bool field(Slice &s) {
    size_t n = 0;
    if (!num(n) || n > end - i)
      return false;
    s = {buf, i, i + n};
    i += n;
    return true;
  }
};
bool lens(const std::vector<size_t> &sizes) {
  if (sizes.empty() || sizes.size() > FILES)
    return false;
  size_t total = 0;
  for (auto n : sizes) {
    if (n > RAW - total)
      return false;
    total += n;
  }
  return true;
}
bool inputs(const std::vector<std::string> &names, const Blobs &files) {
  std::vector<size_t> sizes;
  for (auto &f : files)
    sizes.push_back(f.size());
  return names.size() == files.size() && lens(sizes);
}
bool space(uint8_t c) { return c == 32 || c == 9 || c == 10 || c == 13; }
uint8_t tag(const Blob &f, size_t a, size_t b) {
  if (b - a < 2 || b - a > 8192)
    return 0;
  if (f[a] == 'C' && f[a + 1] == ' ')
    return 1;
  if (b - a >= 4 && std::memcmp(f.data() + a, "KPX ", 4) == 0)
    return 2;
  if (b - a >= 3 && std::memcmp(f.data() + a, "CC ", 3) == 0)
    return 3;
  return 0;
}
struct Part {
  size_t a, b;
};
using Seg = std::pair<int, Blob>;
uint32_t u32(const Blob &f, size_t p) {
  return (uint32_t(f[p]) << 24) | (uint32_t(f[p + 1]) << 16) |
         (uint32_t(f[p + 2]) << 8) | uint32_t(f[p + 3]);
}
// Separate headers, transition times, type indices/records, abbreviations,
// leap/flag arrays and tail. Timestamp deltas wrap in their exact original
// field width, then high-order bytes become adjacent.
bool tzsplit(const Blob &f, bool inverse, std::vector<Seg> &parts) {
  if (f.size() < 44 || std::memcmp(f.data(), "TZif", 4) != 0)
    return false;
  uint8_t first_ver = f[4];
  if (first_ver != 0 && first_ver != '2' && first_ver != '3' &&
      first_ver != '4')
    return false;
  size_t p = 0;
  for (size_t block = 0; block < (first_ver ? 2u : 1u); ++block) {
    if (f.size() - p < 44 || std::memcmp(f.data() + p, "TZif", 4) != 0 ||
        f[p + 4] != first_ver)
      return false;
    auto g = u32(f, p + 20), s = u32(f, p + 24), le = u32(f, p + 28),
         nt = u32(f, p + 32), ty = u32(f, p + 36), ch = u32(f, p + 40);
    size_t w = block ? 8 : 4;
    parts.emplace_back(0, Blob(f.begin() + p, f.begin() + p + 44));
    p += 44;
    std::array<uint64_t, 7> ns = {uint64_t(nt) * w,
                                  nt,
                                  uint64_t(ty) * 6,
                                  ch,
                                  uint64_t(le) * (w + 4),
                                  s,
                                  g};
    for (size_t k = 0; k < ns.size(); ++k) {
      if (ns[k] > f.size() - p)
        return false;
      size_t n = size_t(ns[k]);
      if (!n)
        continue;
      Blob b(n);
      if (k != 0)
        std::copy_n(f.begin() + p, n, b.begin());
      else {
        uint64_t last = 0, mask = w == 8 ? ~uint64_t(0) : 0xffffffffu;
        for (size_t i = 0; i < nt; ++i) {
          uint64_t val = 0;
          for (size_t j = 0; j < w; ++j)
            val = (val << 8) | f[p + (inverse ? j * nt + i : i * w + j)];
          uint64_t d = (inverse ? last + val : val - last) & mask;
          last = inverse ? d : val;
          for (size_t j = 0; j < w; ++j)
            b[inverse ? i * w + j : j * nt + i] =
                uint8_t(d >> (8 * (w - 1 - j)));
        }
      }
      parts.emplace_back(int(1 + k * 2 + block), std::move(b));
      p += n;
    }
  }
  if (p < f.size())
    parts.emplace_back(16, Blob(f.begin() + p, f.end()));
  return true;
}
} // namespace

bool afm_encode(const std::vector<std::string> &names, const Blobs &files,
                Blob &out) {
  if (!inputs(names, files))
    return false;
  std::map<std::pair<unsigned, unsigned>, size_t> shapes;
  std::vector<Blobs> columns;
  Blob head, seq;
  size_t totalrows = 0, recognised = 0;
  for (const auto &f : files) {
    if (f.size() < 16 || std::memcmp(f.data(), "StartFontMetrics", 16) != 0)
      return false;
    size_t count = 0;
    for (size_t a = 0; a < f.size();) {
      size_t b = a;
      while (b < f.size() && f[b] != 10 && f[b] != 13)
        ++b;
      if (b < f.size()) {
        if (f[b++] == 13 && b < f.size() && f[b] == 10)
          ++b;
      }
      std::array<Part, 255> pieces{};
      size_t np = 0;
      unsigned t = tag(f, a, b);
      if (t) {
        size_t c = a;
        while (c < b && np < pieces.size()) {
          size_t stop = c + 1;
          while (stop < b && space(f[stop]) == space(f[c]))
            ++stop;
          pieces[np++] = {c, stop};
          c = stop;
        }
        if (c != b) {
          t = 0;
          np = 0;
        }
      }
      if (!t) {
        np = 1;
        pieces[0] = {a, b};
      } else
        ++recognised;
      auto ins =
          shapes.emplace(std::make_pair(t, unsigned(np)), columns.size());
      if (ins.second)
        columns.emplace_back(np);
      const auto idx = ins.first->second;
      var(seq, idx);
      for (size_t i = 0; i < np; ++i) {
        auto &col = columns[idx][i];
        auto x = pieces[i];
        var(col, x.b - x.a);
        col.insert(col.end(), f.begin() + x.a, f.begin() + x.b);
      }
      if (++totalrows > ROWS)
        return false;
      ++count;
      a = b;
    }
    var(head, count);
  }
  if (!recognised)
    return false;
  bytes(head, seq);
  var(head, columns.size());
  for (auto &shape : columns) {
    var(head, shape.size());
    for (auto &col : shape)
      bytes(head, col);
  }
  if (head.size() > FRAME)
    return false;
  out.swap(head);
  return true;
}
bool afm_decode(const Blob &encoded, const std::vector<size_t> &sizes,
                Blobs &out) {
  if (!lens(sizes) || encoded.size() > FRAME)
    return false;
  Slice r{&encoded, 0, encoded.size()}, seq;
  std::vector<size_t> counts;
  size_t total = 0;
  for (auto n : sizes) {
    size_t k;
    if (!r.num(k) || k > n || k > ROWS - total)
      return false;
    counts.push_back(k);
    total += k;
  }
  if (!r.field(seq) || seq.end - seq.i < total)
    return false;
  size_t ns;
  if (!r.num(ns) || ns == 0 || ns > 766 || ns > r.end - r.i)
    return false;
  std::vector<std::vector<Slice>> cols(ns);
  for (auto &sh : cols) {
    size_t n;
    if (!r.num(n) || n == 0 || n > 255 || n > r.end - r.i)
      return false;
    sh.resize(n);
    for (auto &s : sh)
      if (!r.field(s))
        return false;
  }
  if (r.more())
    return false;
  Blobs result;
  result.reserve(sizes.size());
  for (size_t f = 0; f < sizes.size(); ++f) {
    Blob o;
    o.reserve(sizes[f]);
    for (size_t i = 0; i < counts[f]; ++i) {
      size_t id;
      if (!seq.num(id) || id >= ns)
        return false;
      for (auto &s : cols[id]) {
        Slice frag;
        if (!s.field(frag) || !frag.more() ||
            frag.end - frag.i > sizes[f] - o.size())
          return false;
        o.insert(o.end(), encoded.begin() + frag.i, encoded.begin() + frag.end);
      }
    }
    if (o.size() != sizes[f])
      return false;
    result.emplace_back(std::move(o));
  }
  for (const auto &sh : cols)
    for (auto s : sh)
      if (s.more())
        return false;
  if (seq.more())
    return false;
  out.swap(result);
  return true;
}
bool tzif_encode(const std::vector<std::string> &names, const Blobs &files,
                 Blob &out) {
  if (!inputs(names, files))
    return false;
  std::map<Blob, size_t> known;
  std::vector<Seg> unique;
  std::vector<std::vector<size_t>> refs;
  for (auto &f : files) {
    std::vector<Seg> parts;
    if (!tzsplit(f, false, parts))
      return false;
    refs.emplace_back();
    for (auto &s : parts) {
      auto v = known.emplace(s.second, unique.size());
      if (v.second) {
        if (unique.size() == SEGMENTS)
          return false;
        unique.emplace_back(std::move(s));
      }
      refs.back().push_back(v.first->second);
    }
  }
  std::vector<size_t> order(unique.size()), map(unique.size());
  std::iota(order.begin(), order.end(), 0);
  std::stable_sort(order.begin(), order.end(), [&](size_t x, size_t y) {
    return unique[x].first < unique[y].first;
  });
  for (size_t i = 0; i < order.size(); ++i)
    map[order[i]] = i;
  Blob b;
  for (auto &rr : refs) {
    var(b, rr.size());
    for (auto i : rr)
      var(b, map[i]);
  }
  var(b, order.size());
  for (auto i : order)
    var(b, unique[i].second.size());
  for (auto i : order)
    b.insert(b.end(), unique[i].second.begin(), unique[i].second.end());
  if (b.size() > FRAME)
    return false;
  out.swap(b);
  return true;
}
bool tzif_decode(const Blob &encoded, const std::vector<size_t> &sizes,
                 Blobs &out) {
  if (!lens(sizes) || encoded.size() > FRAME)
    return false;
  Slice r{&encoded, 0, encoded.size()};
  std::vector<std::vector<size_t>> refs(sizes.size());
  for (auto &rr : refs) {
    size_t n;
    if (!r.num(n) || !n || n > 17 || n > r.end - r.i)
      return false;
    rr.resize(n);
    for (auto &i : rr)
      if (!r.num(i))
        return false;
  }
  size_t n;
  if (!r.num(n) || n == 0 || n > SEGMENTS || n > r.end - r.i)
    return false;
  std::vector<size_t> lengths(n), offset(n);
  for (auto &z : lengths)
    if (!r.num(z) || z == 0 || z > RAW)
      return false;
  for (size_t i = 0; i < n; ++i) {
    if (lengths[i] > r.end - r.i)
      return false;
    offset[i] = r.i;
    r.i += lengths[i];
  }
  if (r.more())
    return false;
  Blobs result;
  for (size_t k = 0; k < refs.size(); ++k) {
    Blob transformed;
    transformed.reserve(sizes[k]);
    for (auto i : refs[k]) {
      if (i >= n || lengths[i] > sizes[k] - transformed.size())
        return false;
      transformed.insert(transformed.end(), encoded.begin() + offset[i],
                         encoded.begin() + offset[i] + lengths[i]);
    }
    if (transformed.size() != sizes[k])
      return false;
    std::vector<Seg> parts;
    if (!tzsplit(transformed, true, parts))
      return false;
    Blob f;
    f.reserve(sizes[k]);
    for (auto &part : parts)
      f.insert(f.end(), part.second.begin(), part.second.end());
    result.emplace_back(std::move(f));
  }
  out.swap(result);
  return true;
}

namespace {
struct LaneCuts {
  std::vector<size_t> spans;
  size_t cursor = 0;
  void boundary(size_t pos, bool force = false) {
    if (pos > cursor && (force || pos - cursor >= 4096)) {
      spans.push_back(pos - cursor);
      cursor = pos;
    }
  }
  bool finish(size_t n, std::vector<size_t> &result) {
    boundary(n, true);
    if (cursor != n || spans.empty())
      return false;
    result.swap(spans);
    return true;
  }
};
} // namespace
// Return contiguous spans within this exact transform frame, not independent
// semantic streams that would require an alternative inverse. Variants may
// encode these spans separately.
bool afm_lane_sizes(const Blob &encoded, const std::vector<size_t> &sizes,
                    std::vector<size_t> &lengths) {
  if (!lens(sizes) || encoded.size() > FRAME)
    return false;
  Slice r{&encoded, 0, encoded.size()}, seq;
  size_t totalrows = 0;
  for (auto n : sizes) {
    size_t count;
    if (!r.num(count) || count > n || count > ROWS - totalrows)
      return false;
    totalrows += count;
  }
  if (!r.field(seq) || seq.end - seq.i < totalrows)
    return false;
  size_t nshapes = 0;
  if (!r.num(nshapes) || !nshapes || nshapes > 766 || nshapes > r.end - r.i)
    return false;
  LaneCuts cuts;
  cuts.boundary(r.i, true); // row counts/sequence and shape count
  for (size_t k = 0; k < nshapes; ++k) {
    size_t arity = 0;
    if (!r.num(arity) || !arity || arity > 255 || arity > r.end - r.i)
      return false;
    for (size_t j = 0; j < arity; ++j) {
      Slice v;
      if (!r.field(v))
        return false;
      cuts.boundary(r.i);
    }
  }
  return !r.more() && cuts.finish(encoded.size(), lengths);
}
bool tzif_lane_sizes(const Blob &encoded, const std::vector<size_t> &sizes,
                     std::vector<size_t> &lengths) {
  if (!lens(sizes) || encoded.size() > FRAME)
    return false;
  Slice r{&encoded, 0, encoded.size()};
  for (size_t k = 0; k < sizes.size(); ++k) {
    size_t n;
    if (!r.num(n) || !n || n > 17 || n > r.end - r.i)
      return false;
    for (size_t i = 0; i < n; ++i) {
      size_t unused;
      if (!r.num(unused))
        return false;
    }
  }
  size_t n = 0;
  if (!r.num(n) || !n || n > SEGMENTS || n > r.end - r.i)
    return false;
  std::vector<size_t> dictionary(n);
  for (auto &z : dictionary)
    if (!r.num(z) || !z || z > RAW)
      return false;
  LaneCuts cuts;
  cuts.boundary(r.i, true); // reference plan + dictionary lengths
  for (auto len : dictionary) {
    if (len > r.end - r.i)
      return false;
    r.i += len;
    cuts.boundary(r.i);
  }
  return !r.more() && cuts.finish(encoded.size(), lengths);
}

} // namespace xf
} // namespace ac
