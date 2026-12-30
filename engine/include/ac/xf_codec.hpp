#pragma once
#include "ac/xf_types.hpp"
#include <cstddef>

namespace ac::xf {
// IDs are fixed on disk. ID 1 is one Zstandard frame; ID 2 is one XZ stream
// containing LZMA2, not an external .7z or child process. 0 is verbatim. XF3 accepts only 0, 3 (Huffman), 4 (rANS), 5 (LZ77H), 6 (wide-LZ/rANS).
bool codec_available(int id) noexcept;
bool codec_encode(int id, const Blob& raw, Blob& out);
bool codec_decode(int id, const Blob& packed, std::size_t expected, Blob& out);
#ifdef AC_XF_WITH_LZMA
// Graph-codec helper: one XZ stream containing LZMA2. `extreme` selects the
// slow liblzma preset. A zero `dict_size` keeps the preset dictionary.
bool lzma2_encode(const Blob& raw, Blob& out, int level, bool extreme,
                  std::uint32_t dict_size);
#endif
} // namespace ac::xf
