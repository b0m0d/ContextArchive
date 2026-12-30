// AdaptiveCompress 单元与集成测试（不依赖 GoogleTest，便于快速构建）。
//
// 覆盖：校验和、字节序、位流、各算法组件往返、计算图链、归档端到端、
// 损坏检测、路径安全、随机访问、分块边界。
#include "ac/analyzer.hpp"
#include "ac/archive_cost.hpp"
#include "ac/routes.hpp"
#include "ac/unified.hpp"
#include "../src/format_hint.hpp"
#include "ac/archive.hpp"
#include "ac/patch.hpp"
#include "ac/chunker.hpp"
#include "ac/cluster.hpp"
#include "ac/common.hpp"
#include "ac/hash.hpp"
#include "ac/pipeline.hpp"
#include "ac/frozen_graph_language.hpp"
#include "ac/platform.hpp"
#include "ac/registry.hpp"

#include <algorithm>
#include <numeric>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace {

using namespace ac;

// The 100BP budget is inclusive and counts complete wire bytes. Here two strict
// blocks share one 100-byte graph entry; fast uses two different 100-byte graphs.
// Each isolated block appears equally small, yet the actual 8400->8500 archive fails.
static_assert(archive_fits_decode_tolerance(8400,8400,0));
static_assert(!archive_fits_decode_tolerance(8400,8401,0));
static_assert(!archive_fits_decode_tolerance(8400,8500,100));
static_assert(archive_fits_decode_tolerance(8400,8484,100));
static_assert(!archive_fits_decode_tolerance(8400,8485,100));
static_assert(archive_fits_decode_tolerance(400,401,25));
static_assert(!archive_fits_decode_tolerance(399,400,25));
static_assert(archive_fits_decode_tolerance(200,201,50));
static_assert(!archive_fits_decode_tolerance(99,100,100));
static_assert(archive_fits_decode_tolerance(UINT64_MAX-1,UINT64_MAX,100));

int g_failures = 0;
int g_checks = 0;
int g_cases = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        ++g_checks;                                                                       \
        if (!(condition)) {                                                               \
            ++g_failures;                                                                 \
            std::cerr << "  [失败] " << __FILE__ << ":" << __LINE__ << "  " #condition    \
                      << "\n";                                                            \
        }                                                                                 \
    } while (false)

#define CHECK_THROWS(expression)                                                          \
    do {                                                                                  \
        ++g_checks;                                                                       \
        bool thrown = false;                                                              \
        try {                                                                             \
            expression;                                                                   \
        } catch (const std::exception&) {                                                 \
            thrown = true;                                                                \
        }                                                                                 \
        if (!thrown) {                                                                    \
            ++g_failures;                                                                 \
            std::cerr << "  [失败] " << __FILE__ << ":" << __LINE__                       \
                      << " 期望抛出异常: " #expression << "\n";                           \
        }                                                                                 \
    } while (false)

#define CHECK_NOTHROW(expression)                                                         \
    do {                                                                                  \
        ++g_checks;                                                                       \
        try {                                                                             \
            expression;                                                                   \
        } catch (const std::exception& error) {                                           \
            ++g_failures;                                                                 \
            std::cerr << "  [失败] " << __FILE__ << ":" << __LINE__                       \
                      << " 未期望异常: " << error.what() << "\n";                         \
        }                                                                                 \
    } while (false)

void begin_case(const char* name) {
    static auto previous = std::chrono::steady_clock::now();
    const auto now = std::chrono::steady_clock::now();
    const double elapsed =
        std::chrono::duration<double, std::milli>(now - previous).count();
    std::cout << "- " << name;
    if (elapsed > 2000.0) std::cout << " [上一用例 " << elapsed << " ms]";
    std::cout << std::endl;
    previous = now;
    ++g_cases;
}

Bytes make_random_bytes(std::size_t size, std::uint32_t seed) {
    std::mt19937 generator(seed);
    std::uniform_int_distribution<int> distribution(0, 255);
    Bytes bytes(size);
    for (auto& byte : bytes) byte = static_cast<std::uint8_t>(distribution(generator));
    return bytes;
}

Bytes make_text_bytes(std::size_t size) {
    static const char* text =
        "The quick brown fox jumps over the lazy dog. "
        "数据压缩课程设计：自适应混合无损压缩系统。\n";
    Bytes bytes;
    bytes.reserve(size);
    while (bytes.size() < size) {
        const std::size_t chunk = std::min<std::size_t>(std::strlen(text), size - bytes.size());
        bytes.insert(bytes.end(), text, text + chunk);
    }
    return bytes;
}

Bytes bytes_from_hex(std::string_view hex) {
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        fail("非法十六进制夹具");
        return 0;
    };
    if (hex.size() % 2 != 0) fail("十六进制夹具长度为奇数");
    Bytes out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

Bytes encode_with(const std::string& id, ByteView input, const CodecParams& params = {}) {
    ICodec& codec = CodecRegistry::instance().require(id);
    EncodeResult result = codec.encode(input, params);
    return result.data;
}

Bytes roundtrip_codec(const std::string& id, ByteView input, const CodecParams& params = {}) {
    ICodec& codec = CodecRegistry::instance().require(id);
    EncodeResult encoded = codec.encode(input, params);
    DecodeResult decoded =
        codec.decode(ByteView(encoded.data), ByteView(encoded.metadata), params);
    return decoded.data;
}

void check_bytes_equal(const Bytes& actual, const Bytes& expected, const char* label) {
    ++g_checks;
    if (actual != expected) {
        ++g_failures;
        std::cerr << "  [失败] " << label << " 往返结果不一致: 期望 " << expected.size()
                  << " 字节, 实际 " << actual.size() << " 字节\n";
    }
}

Bytes read_file_bytes(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) fail("无法读取: " + path_to_utf8(path));
    Bytes bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    return bytes;
}

void write_file_bytes(const fs::path& path, const Bytes& bytes) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) fail("无法写入: " + path_to_utf8(path));
    output.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
}

fs::path prepare_directory(const std::string& name) {
    const fs::path base = fs::current_path() / "build" / "test_tmp" / name;
    std::error_code error;
    fs::remove_all(base, error);
    fs::create_directories(base, error);
    if (error) fail("无法创建测试目录: " + error.message());
    return base;
}

// ------------------------------------------------------------ unit tests
void test_crc32c() {
    begin_case("CRC32C 已知向量");
    const std::string text = "123456789";
    const std::uint32_t value =
        crc32c(ByteView(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
    CHECK(value == 0xE3069283u);
    CHECK(crc32c({}) == 0u);
}

void test_varint() {
    begin_case("varint 编码往返");
    const std::vector<std::uint64_t> values = {0, 1, 127, 128, 300, 65535, 1ull << 32,
                                               (1ull << 63) + 7};
    Bytes buffer;
    for (const std::uint64_t value : values) put_varint(buffer, value);
    Reader reader{ByteView(buffer)};
    for (const std::uint64_t value : values) CHECK(reader.varint() == value);
    reader.expect_end();
}

void test_bit_io() {
    begin_case("位流读写");
    Bytes buffer;
    BitWriter writer(buffer);
    const std::vector<std::pair<std::uint32_t, int>> items = {{0, 1},  {1, 1},  {5, 3},
                                                              {300, 9}, {65535, 16},
                                                              {123456, 17}};
    for (const auto& [value, bits] : items) writer.write(value, bits);
    writer.flush();

    BitReader reader{ByteView(buffer)};
    for (const auto& [value, bits] : items) {
        std::uint32_t result = 0;
        CHECK(reader.read(result, bits));
        CHECK(result == value);
    }
}

void test_rle() {
    begin_case("RLE 往返");
    Bytes zeros(10000, 0);
    check_bytes_equal(roundtrip_codec("rle.v1", ByteView(zeros)), zeros, "全零");
    Bytes alternating;
    for (int i = 0; i < 5000; ++i) alternating.push_back(static_cast<std::uint8_t>(i % 2));
    check_bytes_equal(roundtrip_codec("rle.v1", ByteView(alternating)), alternating, "交替");
    Bytes random = make_random_bytes(8000, 7);
    check_bytes_equal(roundtrip_codec("rle.v1", ByteView(random)), random, "随机");
    Bytes empty;
    check_bytes_equal(roundtrip_codec("rle.v1", ByteView(empty)), empty, "空");
}

void test_delta() {
    begin_case("Delta 往返");
    Bytes values;
    for (int i = 0; i < 4000; ++i) {
        const std::uint32_t value = 1000u + static_cast<std::uint32_t>(i) * 3u;
        values.push_back(static_cast<std::uint8_t>(value & 0xFFu));
        values.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
        values.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFFu));
        values.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFFu));
    }
    for (const int width : {1, 2, 4}) {
        CodecParams params{{"width", std::to_string(width)}};
        check_bytes_equal(roundtrip_codec("delta.v1", ByteView(values), params), values,
                          "数值序列");
    }
    Bytes random = make_random_bytes(4096, 11);
    check_bytes_equal(roundtrip_codec("delta.v1", ByteView(random)), random, "随机");
    Bytes empty;
    check_bytes_equal(roundtrip_codec("delta.v1", ByteView(empty)), empty, "空");
}

// G4.2 P1 contract fixtures. These check the actual wire format, not just
// roundtrip: a symmetric encode/decode bug would otherwise pass both ways.
// Golden examples come from the frozen baseline in build/g (unified.cpp
// 2026-12-20 20:41) and from docs/G4.2-审阅结论与实施方案.md §三.
void test_g42_serial_primitives_contract() {
    begin_case("G4.2 store/stride/wordplane 契约（极小串行文法基础）");
    // store: identity, no private header; a node still owns one (empty)
    // metadata blob in the chain wrapper.
    for (const Bytes& input : {Bytes{}, Bytes{1, 2, 3}, make_random_bytes(257, 42)}) {
        auto encoded = encode_chain({GraphNode("store.v1")}, ByteView(input));
        check_bytes_equal(encoded.data, input, "store 原样 data");
        CHECK(encoded.node_metadata.size() == 1 && encoded.node_metadata[0].empty());
        check_bytes_equal(decode_chain({GraphNode("store.v1")}, encoded.data,
                                       encoded.node_metadata), input, "store 回读");
    }
    // stride: data==input length, no metadata; decoder needs the lag param;
    // lag >= n is a legal identity, not an error.
    {
        const auto chain = parse_chain("stride.v1(lag=3)");
        const Bytes input{10, 20, 13, 25, 18, 7};
        const Bytes expected = bytes_from_hex("0a140d0ffefa");
        auto encoded = encode_chain(chain, input);
        check_bytes_equal(encoded.data, expected, "stride lag=3 黄金向量");
        CHECK(encoded.node_metadata.size() == 1 && encoded.node_metadata[0].empty());
        check_bytes_equal(decode_chain(chain, encoded.data, encoded.node_metadata),
                          input, "stride lag=3 回读");
        bool wrong_succeeds = false;
        try {
            wrong_succeeds = decode_chain(parse_chain("stride.v1(lag=2)"),
                                          encoded.data, encoded.node_metadata) == input;
        } catch (const std::exception&) {
            wrong_succeeds = false;
        }
        CHECK(!wrong_succeeds);
    }
    {
        const Bytes input{10, 20};
        auto encoded = encode_chain(parse_chain("stride.v1(lag=5)"), input);
        check_bytes_equal(encoded.data, input, "stride lag>=n 恒等");
        check_bytes_equal(decode_chain(parse_chain("stride.v1(lag=5)"), encoded.data,
                                       encoded.node_metadata), input, "stride 恒等回读");
    }
    CHECK_THROWS(validate_chain(parse_chain("stride.v1(lag=0)")));
    CHECK_THROWS(validate_chain(parse_chain("stride.v1(lag=4097)")));

    // wordplane: single packed byte stream, no metadata; width=2/4; step is
    // in whole words; the first min(step,count) words and the final n%width
    // bytes are not transformed.
    {
        const auto chain = parse_chain("wordplane.v1(width=2,step=1)");
        const Bytes input = bytes_from_hex("e803e903ea03eb03");
        auto encoded = encode_chain(chain, input);
        check_bytes_equal(encoded.data, bytes_from_hex("e803020202000000"),
                          "wordplane w2 s1 黄金向量");
        CHECK(encoded.node_metadata.size() == 1 && encoded.node_metadata[0].empty());
        check_bytes_equal(decode_chain(chain, encoded.data, encoded.node_metadata),
                          input, "wordplane w2 s1 回读");
    }
    {
        const auto chain = parse_chain("wordplane.v1(width=2,step=1)");
        const Bytes input = bytes_from_hex("e803e903aa");
        auto encoded = encode_chain(chain, input);
        check_bytes_equal(encoded.data, bytes_from_hex("e8030200aa"),
                          "wordplane 尾字节复制而非差分");
        check_bytes_equal(decode_chain(chain, encoded.data, encoded.node_metadata),
                          input, "wordplane 尾块回读");
    }
    {
        const auto chain = parse_chain("wordplane.v1(width=4,step=1)");
        const Bytes input = bytes_from_hex("01000000020000000300000004000000");
        auto encoded = encode_chain(chain, input);
        check_bytes_equal(encoded.data, bytes_from_hex("01000000020202000000000000000000"),
                          "wordplane w4 s1 黄金向量");
        check_bytes_equal(decode_chain(chain, encoded.data, encoded.node_metadata),
                          input, "wordplane w4 回读");
    }
    {
        // first min(step,count)=2 words copied; remaining two words differenced.
        const auto chain = parse_chain("wordplane.v1(width=2,step=2)");
        const Bytes input = bytes_from_hex("e803e903ea03eb03");
        auto encoded = encode_chain(chain, input);
        check_bytes_equal(encoded.data, bytes_from_hex("e803e90304040000"),
                          "wordplane w2 s2 黄金向量");
        check_bytes_equal(decode_chain(chain, encoded.data, encoded.node_metadata),
                          input, "wordplane w2 s2 回读");
    }
    CHECK_THROWS(validate_chain(parse_chain("wordplane.v1(width=3)")));
    CHECK_THROWS(validate_chain(parse_chain("wordplane.v1(width=2,step=0)")));
    CHECK_THROWS(validate_chain(parse_chain("wordplane.v1(width=2,step=65)")));
}

void test_g42_delta_contract() {
    begin_case("G4.2 delta.v1 契约（黄金向量/头部/尾部）");
    const CodecParams width2{{"width", "2"}};
    const GraphChain chain{GraphNode("delta.v1", width2)};
    {
        // Example from G4.2: w=2, [10,20,13,25,18] -> [10,20,3,5,5].
        // Wire: raw_size u32 LE + width u8 + all difference bytes. The
        // first min(n,width) bytes are copied; there is no trailing tail.
        const Bytes input{10, 20, 13, 25, 18};
        const Bytes expected{5, 0, 0, 0, 2, 10, 20, 3, 5, 5};
        auto encoded = encode_chain(chain, input);
        check_bytes_equal(encoded.data, expected, "delta w=2 黄金向量 data");
        CHECK(encoded.node_metadata.size() == 1 && encoded.node_metadata[0].empty());

        // Decode reads width from the wire header; the external chain width
        // is irrelevant (and must not silently change the result).
        auto decoded = decode_chain(parse_chain("delta.v1(width=7)"), encoded.data,
                                    encoded.node_metadata);
        check_bytes_equal(decoded, input, "delta 头内 width 优先");
    }
    {
        // Boundary sizes around width, including the old tail misconception:
        // a trailing byte is not copied literally; it is difference-encoded.
        const std::vector<std::pair<Bytes, Bytes>> cases = {
            {Bytes{}, Bytes{0, 0, 0, 0, 2}},
            {Bytes{10}, Bytes{1, 0, 0, 0, 2, 10}},
            {Bytes{10, 20}, Bytes{2, 0, 0, 0, 2, 10, 20}},
            {Bytes{10, 20, 13}, Bytes{3, 0, 0, 0, 2, 10, 20, 3}},
            {Bytes{10, 20, 13, 25}, Bytes{4, 0, 0, 0, 2, 10, 20, 3, 5}},
        };
        for (const auto& [input, expected] : cases) {
            auto encoded = encode_chain(chain, ByteView(input));
            check_bytes_equal(encoded.data, expected, "delta 宽度边界黄金向量");
            check_bytes_equal(decode_chain(chain, encoded.data, encoded.node_metadata),
                              input, "delta 宽度边界往返");
        }
    }
    CHECK_THROWS(validate_chain(parse_chain("delta.v1(width=0)")));
    CHECK_THROWS(validate_chain(parse_chain("delta.v1(width=9)")));
    auto encoded = encode_chain(chain, Bytes{10, 20, 13, 25, 18});
    {
        Bytes bad = encoded.data;
        bad[4] = 0;  // wire width 0
        CHECK_THROWS(decode_chain(chain, bad, encoded.node_metadata));
    }
    {
        Bytes truncated = encoded.data;
        truncated.pop_back();
        CHECK_THROWS(decode_chain(chain, truncated, encoded.node_metadata));
    }
    {
        Bytes extra = encoded.data;
        extra.push_back(0);
        CHECK_THROWS(decode_chain(chain, extra, encoded.node_metadata));
    }
    CHECK_THROWS(decode_chain(chain, encoded.data, {}));
}

void test_g42_zstd_contract() {
    if (!CodecRegistry::instance().find("zstd.v1")) return;
    begin_case("G4.2 zstd.v1 契约（解码身份/字典依赖/禁配）");
    const Bytes plain = make_text_bytes(65536);
    const Bytes small(plain.begin(), plain.begin() + 16384);
    const auto l1 = parse_chain("zstd.v1(level=1)");
    const auto l3 = parse_chain("zstd.v1(level=3)");
    const auto l3m6 = parse_chain("zstd.v1(level=3,match=6)");
    const auto enc1 = encode_chain(l1, plain);
    const auto enc3 = encode_chain(l3, plain);
    const auto encm = encode_chain(l3m6, plain);

    // level and match select an encoder strategy only; decode must not care.
    // These are the identities that must not be confused in cache/graph keys:
    // wire semantic key = output frame + external dictionary.
    check_bytes_equal(decode_chain(parse_chain("zstd.v1(level=19)"), enc1.data,
                                   enc1.node_metadata), plain, "level 非解码依赖");
    check_bytes_equal(decode_chain(parse_chain("zstd.v1(level=1,match=6)"), enc3.data,
                                   enc3.node_metadata), plain, "match 非解码依赖");
    check_bytes_equal(decode_chain(parse_chain("zstd.v1(level=1,match=5)"), encm.data,
                                   encm.node_metadata), plain, "match 档位不参与解码");
    // An independent Zstd wire decoder with no codec params is sufficient.
    {
        auto& codec = CodecRegistry::instance().require("zstd.v1");
        auto direct = codec.decode(ByteView(enc1.data), {}, {});
        check_bytes_equal(direct.data, plain, "裸 zstd 帧可解");
        for (const auto& [bytes, label] : {std::pair{enc1.data, "l1"}, {enc3.data, "l3"},
                                           {encm.data, "m6"}}) {
            CHECK(!bytes.empty() && bytes.size() < plain.size());
            (void)label;
        }
    }
    {
        // Old wire read: frame produced by the frozen build/g (Zstd 1.5.7)
        // for 256 bytes of the repeated phrase below; see
        // benchmark/g4.2/p1/contract-vectors.json.
        const std::string phrase =
            "G4.2 zstd.v1 golden frame: alpha beta gamma delta\n";
        Bytes golden_input(256);
        for (std::size_t i = 0; i < golden_input.size(); ++i)
            golden_input[i] = static_cast<std::uint8_t>(phrase[i % 48]);
        const Bytes golden_frame = bytes_from_hex(
            "28b52ffd600000cd0100040347342e32207a7374642e763120676f6c64656e206672616d653a"
            "20616c70686120626574612067616d6d612064656c740100d09c948202");
        check_bytes_equal(
            decode_chain(l1, golden_frame, std::vector<Bytes>{Bytes{}}),
            golden_input, "旧 Zstd 帧新读黄金向量");
    }

    // The dictionary is a real decoder dependency and belongs to the wire
    // semantic identity. Without the right dictionary the frame is invalid.
    const Bytes dictbytes(plain.begin(), plain.begin() + 4096);
    const std::string dict64 = base64_encode(ByteView(dictbytes));
    const auto dict_chain = parse_chain("zstd.v1(level=3,dict=" + dict64 + ")");
    const auto with_dict = encode_chain(dict_chain, small);
    CHECK(with_dict.data.size() < encode_chain(l3, small).data.size());
    check_bytes_equal(decode_chain(dict_chain, with_dict.data, with_dict.node_metadata),
                      small, "同字典回读");
    CHECK_THROWS(decode_chain(parse_chain("zstd.v1(level=1)"), with_dict.data,
                              with_dict.node_metadata));
    {
        const Bytes wrong(4096, 7);
        bool wrong_succeeds = false;
        try {
            auto decoded = decode_chain(
                parse_chain("zstd.v1(level=1,dict=" + base64_encode(ByteView(wrong)) + ")"),
                with_dict.data, with_dict.node_metadata);
            wrong_succeeds = decoded == small;
        } catch (const std::exception&) {
            wrong_succeeds = false;
        }
        CHECK(!wrong_succeeds);
    }
    // 32,000 is the decoded dictionary limit (not the Base64 length).
    {
        const std::string d32 = base64_encode(ByteView(Bytes(32000, 'A')));
        const auto at_limit = parse_chain("zstd.v1(level=3,dict=" + d32 + ")");
        const Bytes a(4096, 'A');
        check_bytes_equal(decode_chain(at_limit, encode_chain(at_limit, a).data,
                                       encode_chain(at_limit, a).node_metadata),
                          a, "字典 32000 字节边界");
        CHECK_THROWS(encode_chain(
            parse_chain("zstd.v1(level=3,dict=" + base64_encode(ByteView(Bytes(32001, 'A'))) + ")"),
            a));
    }
    // Parameter combinations that are intentionally forbidden at encode time.
    CHECK_THROWS(encode_chain(parse_chain("zstd.v1(level=1,match=6)"), small));
    CHECK_THROWS(encode_chain(parse_chain("zstd.v1(level=2,match=6)"), small));
    CHECK_THROWS(encode_chain(parse_chain("zstd.v1(level=3,match=6,dict=" + dict64 + ")"), small));
    CHECK_THROWS(encode_chain(parse_chain("zstd.v1(level=1,match=5,dict=" + dict64 + ")"), small));
    // Empty input still produces a valid self-describing frame.
    {
        const Bytes empty;
        auto encoded = encode_chain(l3, empty);
        check_bytes_equal(decode_chain(l1, encoded.data, encoded.node_metadata), empty,
                          "空输入 Zstd 帧");
        CHECK_THROWS(decode_chain(l1, ByteView(encoded.data),
                                  std::vector<Bytes>{Bytes{1}}));
    }
}

void test_g42_dag_contract() {
    begin_case("G4.2 dag.v1 契约（外部单流/黄金向量/限额）");
    const std::string spec =
        "in:split:a+b|a:delta.v1(width=1):x|b:store.v1:y|x+y:join:out";
    const Bytes input{1, 2, 3, 4, 5, 6};
    const Bytes spec_bytes(spec.begin(), spec.end());
    const CodecParams params{{"spec", base64_encode(ByteView(spec_bytes))}};
    // External ICodec contract: exactly one byte input -> one byte output plus
    // metadata; the internal multi-port topology lives behind dag.v1.
    auto& codec = CodecRegistry::instance().require("dag.v1");
    const auto direct = codec.encode(ByteView(input), params);
    // split(width=2): a=[1,3,5], b=[2,4,6]; a: delta1 -> [3,0,0,0,1,1,2,2],
    // b: store -> [2,4,6]; join writes u64 lengths then concatenates.
    // Metadata: two branch blobs (u32 0 wrapped in u32 4) + two join u64 lengths.
    const Bytes expected_data{3, 0, 0, 0, 1, 1, 2, 2, 2, 4, 6};
    const Bytes expected_meta{
        4, 0, 0, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 0, 0, 0, 0,
        8, 0, 0, 0, 0, 0, 0, 0,
        3, 0, 0, 0, 0, 0, 0, 0};
    check_bytes_equal(direct.data, expected_data, "dag 黄金向量 data");
    check_bytes_equal(direct.metadata, expected_meta, "dag 黄金向量 metadata");
    check_bytes_equal(codec.decode(ByteView(direct.data), ByteView(direct.metadata), params).data,
                      input, "dag 直接 ICodec 回读");

    auto graph = graph_from_text(spec);
    CHECK(graph.size() == 1 && graph[0].codec == "dag.v1");
    for (const std::size_t n : {0u, 1u, 2u, 3u, 6u, 17u}) {
        Bytes data(input.begin(), input.begin() + n);
        auto encoded = encode_chain(graph, data);
        check_bytes_equal(decode_chain(graph, encoded.data, encoded.node_metadata),
                          data, "dag 链往返");
    }
    {
        auto encoded = encode_chain(graph, input);
        auto bad = encoded.node_metadata;
        bad[0].pop_back();
        CHECK_THROWS(decode_chain(graph, encoded.data, bad));
    }
    // Limits (source: dag.cpp compile_graph, G4.2 §三).
    {
        Bytes too_long(8193, 'x');
        CHECK_THROWS(encode_with("dag.v1", ByteView(input),
                                 CodecParams{{"spec", base64_encode(ByteView(too_long))}}));
    }
    auto chain_spec = [](int nodes) {
        std::string result;
        for (int i = 1; i <= nodes; ++i) {
            if (i > 1) result += "|";
            result += (i == 1 ? "in" : "p" + std::to_string(i - 1));
            result += ":store.v1:";
            result += (i == nodes ? "out" : "p" + std::to_string(i));
        }
        return result;
    };
    CHECK_NOTHROW(graph_from_text(chain_spec(64)));
    CHECK_THROWS(graph_from_text(chain_spec(65)));
    {
        std::string many = "in:split:";
        for (int i = 0; i < 25; ++i) many += (i ? "+a" : "a") + std::to_string(i);
        CHECK_THROWS(graph_from_text(many));
    }
    {
        std::string branch = "in:";
        for (int i = 0; i < 17; ++i) branch += (i ? "->store.v1" : "store.v1");
        branch += ":out";
        CHECK_THROWS(graph_from_text(branch));
    }
    CHECK_THROWS(graph_from_text("in:dag.v1:out"));
}

void test_frame_reuse() {
    if (!CodecRegistry::instance().find("zstd.v1")) return;
    begin_case("Zstd match tuning and decode reuse");
    auto base=parse_chain("zstd.v1(level=3)");
    auto a=parse_chain("zstd.v1(level=3,match=6)");
    auto b=parse_chain("zstd.v1(level=3,match=5)");
    Bytes buf(1048576,0xaa);
    auto original=buf.data();
    for (unsigned n:{1048576u,7u,65536u,0u,1048575u}) {
        auto bytes=make_random_bytes(n,146);
        if (n>4096) for(size_t i=2048;i<n;++i) bytes[i]=bytes[i%2048];
        auto reference=encode_chain(base,bytes);
        for (const auto& graph:{a,b,base}) {
            auto frame=encode_chain(graph,bytes);
            buf=decode_chain(graph,frame.data,frame.node_metadata,std::move(buf));
            CHECK(buf==bytes);
            if(n) CHECK(buf.data()==original);
            // The frame is independently decodable by an ordinary Zstd decoder.
            CHECK(decode_chain(base,frame.data,frame.node_metadata)==bytes);
            auto broken=frame.data;
            broken.pop_back();
            CHECK_THROWS(decode_chain(graph,broken,frame.node_metadata,Bytes(n)));
        }
        CHECK(encode_chain(base,bytes).data==reference.data);
    }
    CHECK_THROWS(validate_chain(parse_chain("zstd.v1(match=4)")));
    CHECK_THROWS(encode_chain(parse_chain("zstd.v1(level=2,match=6)"),buf));
}

void test_reuse_signatures() {
    begin_case("Parallel reuse signatures and shifted copies");
    CHECK_THROWS(reuse_signature(Bytes(65535)));
    for (size_t n : {65536u,65537u,131077u,1048576u,4194304u}) {
        auto raw=make_random_bytes(n,314);
        auto sig=reuse_signature(raw);
        CHECK(reuse_score(sig,sig)==13);
        // Compare the runtime dispatch with a byte-order independent oracle.
        for (size_t j=0;j<sig.minima.size();++j) {
            const size_t start=j>=8 ? (n-16384)*(j-7)/5 : n<131072 ? (n-16384)*j/7 : j<4 ? j*16384 : n-(8-j)*16384;
            uint32_t least=UINT32_MAX;
            for (size_t i=start;i+8<=start+16384;++i) {
                uint64_t word=0;
                for (unsigned k=0;k<8;++k) word|=uint64_t(raw[i+k])<<(8*k);
                uint32_t hash=(uint32_t(word)*0x9e3779b1u)^(uint32_t(word>>32)*0x85ebca87u);
                if (hash) least=std::min(least,hash);
            }
            CHECK(sig.minima[j]==least);
        }
        for (unsigned nshift:{1u,127u,1001u,4097u}) {
            auto shifted=raw;
            std::rotate(shifted.begin(),shifted.begin()+nshift,shifted.end());
            auto patch=reuse_patch(raw,shifted,raw.size());
            CHECK(!patch.empty());
            if (!patch.empty()) CHECK(apply_patch(raw,patch,n)==shifted);
        }
    }
    auto zero=reuse_signature(Bytes(65536));
    CHECK(zero.minima[0]==UINT32_MAX);
}

void test_sparse_bases() {
    begin_case("Sparse base lookup and shifted LZ copies");
    SparseBases bases;
    uint32_t ref=9999;
    uint64_t candidates=0;
    const auto raw=make_random_bytes(1u<<18,711);
    CHECK(bases.probe(raw,ref,candidates).empty());
    bases.remember(73,raw,raw.size()/2);
    CHECK(bases.size()==1);
    for (int shift:{-2049,-1024,-257,-33,-7,-1,0,1,7,31,32,4097}) {
        auto target=raw;
        if (shift>0) target.insert(target.begin(),shift,37);
        if (shift<0) target.erase(target.begin(),target.begin()-shift);
        target[113]^=1;
        target.insert(target.begin()+40000,122,9);
        target.erase(target.begin()+77000,target.begin()+77019);
        target.back()^=4;
        auto patch=bases.probe(target,ref,candidates);
        CHECK(!patch.empty());
        CHECK(patch.size()<6000);
        CHECK(ref==73);
        if (!patch.empty()) CHECK(apply_patch(raw,patch,target.size())==target);
    }
    // Matching probes never authorize unverified COPY instructions.
    auto hostile=make_random_bytes(raw.size(),714);
    for (size_t j=0;j<8;++j) {
        auto start=(raw.size()-1568)*j/7;
        std::copy_n(raw.begin()+start,1568,hostile.begin()+start);
    }
    CHECK(bases.probe(hostile,ref,candidates).empty());
    for (uint32_t i=0;i<130;++i) {
        auto next=make_random_bytes(65536,i+91);
        bases.remember(i+100,next,50000);
        auto patch=bases.probe(next,ref,candidates);
        CHECK(!patch.empty() && ref==i+100);
        if (!patch.empty()) CHECK(apply_patch(next,patch,next.size())==next);
    }
    CHECK(bases.size()==128);
    CHECK(bases.probe(raw,ref,candidates).empty());
    CHECK(candidates>=142);
}

void test_unified() {
    begin_case("Unified lowering, sample budget and legacy decoder");
    CHECK(graph_entry_bytes({GraphNode("store.v1")})==6+2+8+2);
    CHECK(graph_entry_bytes({GraphNode("zstd.v1",CodecParams{{"level","3"}})})==6+2+7+2+2+5+2+1);
    for (size_t n:{1u,7u,8u,17u,18u,19u,65535u,65536u,262144u,1048576u,1048591u}) {
        auto data=make_random_bytes(n,192);
        for (size_t j=64;j<n;++j)
            if (j%19) data[j]=data[j-(j%3 ? 11 : 47)];
        GraphChain planes{GraphNode("wordplane.v1")};
        auto delta=encode_chain(planes,data);
        CHECK(decode_chain(planes,delta.data,delta.node_metadata)==data);
#ifdef AC_WITH_ZSTD
        auto plan=compile_graph(data);
        CHECK(plan.candidates.size()<=1);
        PlannerConfig cfg;
        cfg.route_model="unified";
        auto b=BlockCompressor(cfg).compress(data);
        CHECK(decode_chain(b.chain,b.payload,b.metadata)==data);
        Bytes owned=data;
        owned.reserve(n+n/128+1024);
        auto moved=BlockCompressor(cfg).compress_owned(std::move(owned));
        CHECK(moved.payload==b.payload);
        CHECK(chain_key(moved.chain)==chain_key(b.chain));
        CHECK(moved.metadata==b.metadata);
#endif
    }
#ifdef AC_WITH_ZSTD
    Bytes counters;
    for (unsigned j=0;j<(1u<<18);++j) put_u32(counters,j*13+(j%7));
    auto typed=compile_graph(counters,"size");
    CHECK(typed.available>=2);
    CHECK(typed.candidates.size()==1);
    auto one=encode_chain(typed.candidates.front().chain,counters);
    CHECK(decode_chain(typed.candidates.front().chain,one.data,one.node_metadata)==counters);
    {
        UnifiedTrace trace;
        auto traced=compile_unified(counters,"size",&trace);
        CHECK(traced.preferred==typed.preferred);
        CHECK(trace.profile_bytes>0);
        CHECK(trace.probe_budget_bytes==std::min<size_t>(counters.size()/12,64u<<10));
        CHECK(trace.probe_calls>=2);
        CHECK(trace.probe_input_bytes>0 && trace.probe_input_bytes<=trace.probe_budget_bytes);
        CHECK(trace.baseline_sample_bytes>0);
        CHECK(trace.trials.size()>=2);
        CHECK(std::count_if(trace.trials.begin(),trace.trials.end(),
                            [](const auto& t){return t.chosen;})==1);
        const auto chosen=std::find_if(trace.trials.begin(),trace.trials.end(),
                                       [](const auto& t){return t.chosen;});
        CHECK(chosen!=trace.trials.end() && chosen->id==traced.preferred);
        CHECK(trace.decision.ends_with(".verified"));
    }
    {
        UnifiedTrace trace;
        Bytes tiny(counters.begin(),counters.begin()+1024);
        auto small=compile_unified(tiny,"balanced",&trace);
        CHECK(small.preferred==0 && trace.decision=="small.baseline");
        CHECK(trace.profile_bytes==0 && trace.probe_calls==0 && trace.trials.empty());
    }
    for (auto goal:{"balanced","decode","size"}) {
        auto choice=compile_graph(counters,goal);
        CHECK(choice.candidates.size()==1);
        if (std::string_view(goal)=="decode") CHECK(choice.preferred!=4 && choice.preferred!=9);
    }
    auto mixed=make_random_bytes(1u<<20,273);
    std::fill_n(mixed.begin(),1024,0);
    CHECK(compile_graph(mixed,"size").preferred==0);
    // The high-entropy profile is only a proposal now. It must pass the same
    // baseline comparison and cannot resurrect the retired anchor shortcut.
    CHECK(compile_graph(mixed).candidates.at(0).execution!=Execution::anchors);
    PlannerConfig cfg;
    cfg.route_model="unified";
    auto stored=BlockCompressor(cfg).compress(mixed);
    CHECK(decode_chain(stored.chain,stored.payload,stored.metadata)==mixed);
    auto noise=make_random_bytes(1u<<20,815);
    auto plan=compile_graph(noise);
    // Uniform entropy alone must not replace the Zstd 3 baseline: the sparse
    // tolerance is disabled when the baseline sample does not compress >=5%.
    CHECK(plan.preferred==0);
    CHECK(plan.candidates.at(0).execution==Execution::chain);
    for (size_t n:{300u<<10,480u<<10,768u<<10}) {
        Bytes block(counters.begin(),counters.begin()+n);
        UnifiedTrace trace;
        auto shorter=compile_unified(block,"balanced",&trace);
        CHECK(shorter.candidates.size()==1);
        CHECK(trace.probe_calls>0 && trace.probe_input_bytes<=trace.probe_budget_bytes);
        CHECK(trace.trials.size()>=2);
        auto encoded=encode_chain(shorter.candidates.front().chain,block);
        CHECK(decode_chain(shorter.candidates.front().chain,encoded.data,encoded.node_metadata)==block);
    }
#endif
}

void test_global_graph() {
    begin_case("Global graph: layout, bounded cuts and synthesized streams");
    auto l=plan_layout({{80,".txt",0},{600,".html",1},{154000,".pdf",2},
                        {153700,".PDF",3},{0,".txt",4}},5,1u<<20);
    CHECK(l.groups[0] && l.groups[0]==l.groups[1] && !l.groups[4]);
    CHECK(l.references[2] && l.references[3] && !l.references[1]);
    CHECK(plan_regions({}).empty());
    auto mixed=make_random_bytes(512u<<10,168);
    mixed.resize((1u<<20)+17,0);
    const std::vector<size_t> expected{512u<<10,(512u<<10)+17};
    CHECK(plan_regions(mixed)==expected);
#ifdef AC_WITH_ZSTD
    {
        std::string packed(256u<<10,'X');
        packed.replace(0,4,"PK\003\004");
        auto bytes=[](const std::string& x){return ByteView(reinterpret_cast<const uint8_t*>(x.data()),x.size());};
        UnifiedTrace t;
        auto direct=compile_unified(bytes(packed),"balanced",&t);
        CHECK(t.probe_calls==0 && t.decision=="format.packed.baseline");
        CHECK(direct.candidates.front().chain.front().codec=="zstd.v1");
        std::string wav(65536,'\0');
        wav.replace(0,4,"RIFF"); wav.replace(8,8,"WAVEfmt ");
        wav[5]=char(255); wav[4]=char(248);
        wav[16]=16; wav[20]=1; wav[22]=2; wav[32]=4; wav[34]=16;
        wav.replace(36,4,"data"); wav[40]=char(212); wav[41]=char(255);
        CHECK(format_hint::inspect(wav).width==4);
        wav[32]=0;
        CHECK(format_hint::inspect(wav).width==1);
        wav[19]=char(255);
        CHECK(format_hint::inspect(wav).width==1);
        std::string csv;
        for(int i=0;i<20000;i++)
            csv+=std::to_string(300000+i)+",device"+std::to_string(i%31)+","+
                 std::to_string(1234000+i*3)+","+std::to_string(400000-i%91)+"\n";
        auto cols=compile_unified(bytes(csv),"balanced",&t);
        CHECK(t.decision=="format.columns.verified");
        CHECK(t.probe_input_bytes<=t.probe_budget_bytes);
        CHECK(cols.candidates.size()>=2 && cols.candidates.front().chain.front().codec=="zstd.v1");
        auto& graph=cols.candidates[1].chain;
        auto enc=encode_chain(graph,bytes(csv));
        CHECK(decode_chain(graph,enc.data,enc.node_metadata)==Bytes(csv.begin(),csv.end()));
    }
    Bytes striped=make_random_bytes(1u<<20,175);
    for (size_t i=0;i<striped.size();i+=4) {
        striped[i+1]=0;
        striped[i+2]=uint8_t(i/4);
        striped[i+3]=0;
    }
    UnifiedTrace trace;
    auto selection=compile_unified(striped,"balanced",&trace);
    CHECK(std::any_of(trace.trials.begin(),trace.trials.end(),[](auto& trial){return trial.id==20;}));
    CHECK(trace.probe_input_bytes<=trace.probe_budget_bytes);
    CHECK(selection.candidates.at(0).id==20);
    auto chain=selection.candidates.at(0).chain;
    auto b=encode_chain(chain,striped);
    CHECK(decode_chain(chain,b.data,b.node_metadata)==striped);
#endif
}

void test_regions() {
    begin_case("Regional partition and tail coverage");
    constexpr size_t k=256u<<10;
    CHECK(region_lengths({}).empty());
    for (size_t n:{size_t(1),k-1,k,k+k/2-1,k+k/2,4*k,16*k}) {
        Bytes constant(n,65);
        CHECK(region_lengths(constant)==std::vector<size_t>{n});
    }
    auto first=make_random_bytes(2*k,145);
    first.resize(5*k,0);
    first.resize(5*k+k/2,127);
    const std::vector<size_t> expected{2*k,3*k,k/2};
    CHECK(region_lengths(first)==expected);
    auto last=make_random_bytes(k,98);
    last.resize(k+k/2-1,0);
    CHECK(region_lengths(last)==std::vector<size_t>{last.size()});
    Bytes lag(2*k);
    for (size_t i=0;i<k;++i) {
        lag[i]=uint8_t(i%2);
        lag[k+i]=uint8_t((i/8)%2);
    }
    CHECK(region_lengths(lag).size()==2);
}

void test_cjk() {
    begin_case("CJK packed UTF-8 boundaries");
    auto& codec=CodecRegistry::instance().require("cjk.v1");
    Bytes every;
    for(unsigned u=0x3000;u<0xac00;++u) {
        every.push_back(uint8_t(0xe0+(u>>12)));
        every.push_back(uint8_t(128|((u>>6)&63)));
        every.push_back(uint8_t(128|(u&63)));
    }
    for (unsigned k=0;k<256;++k) {
        Bytes x{0xef,uint8_t(188+(k>>6)),uint8_t(128+(k&63))};
        auto r=codec.encode(x,{});
        CHECK(r.data.size()==(k==12?1:2));
        CHECK(codec.decode(r.data,r.metadata,{}).data==x);
    }
    auto packed=codec.encode(every,{});
    CHECK(packed.data.size()==2*0x7c00-1);
    CHECK(codec.decode(packed.data,packed.metadata,{}).data==every);
    for (size_t n=0;n<70;++n) {
        auto raw=make_random_bytes(n,n+53);
        CHECK(roundtrip_codec("cjk.v1",raw,{})==raw);
        raw.insert(raw.end(),every.begin()+n%3,every.begin()+900+n);
        raw.insert(raw.end(),{0xea,0xbc,0x80,0xff,0xe4,0xb8});
        CHECK(roundtrip_codec("cjk.v1",raw,{})==raw);
    }
    CHECK_THROWS(codec.decode(Bytes{128,0},Bytes{},{}));
    CHECK_THROWS(codec.decode(Bytes{128,0},Bytes{3,0,0,0,0},{}));
    CHECK_THROWS(codec.decode(Bytes{128,0},Bytes{1,0,0,128},{}));
    CHECK_THROWS(codec.decode(Bytes{128,0,255},Bytes{4,0,0,0},{}));
    CHECK_THROWS(codec.decode(Bytes{255,1},Bytes{3,0,0,0},{}));
    CHECK_THROWS(codec.decode(Bytes{128,0},Bytes{255,255,255,127},{}));
    CHECK_THROWS(codec.decode(Bytes{128,0,128,1,128,2},Bytes{7,0,0,0},{}));
}

void test_stride_planes() {
    begin_case("Stride and word-plane transforms");
    for (unsigned n:{0u,1u,2u,3u,4u,5u,15u,17u,129u,257u,4097u,65539u}) {
        auto raw=make_random_bytes(n,n+43);
        for (int k:{1,3,16,4096}) {
            CodecParams p{{"lag",std::to_string(k)}};
            CHECK(roundtrip_codec("stride.v1",raw,p)==raw);
        }
        for (int w:{2,4}) for (int k:{1,3,64}) {
            CodecParams p{{"width",std::to_string(w)},{"step",std::to_string(k)}};
            CHECK(roundtrip_codec("wordplane.v1",raw,p)==raw);
        }
    }
    CHECK_THROWS(validate_chain(parse_chain("wordplane.v1(width=3)")));
    CHECK_THROWS(validate_chain(parse_chain("wordplane.v1(step=0)")));
    CHECK_THROWS(validate_chain(parse_chain("stride.v1(lag=4097)")));
    auto& codec=CodecRegistry::instance().require("wordplane.v1");
    const Bytes raw{255,255,0,0,255,255,99};
    const Bytes expected{255,255,2,1,0,0,99};
    CHECK(codec.encode(raw,{}).data==expected);
    CHECK_THROWS(codec.decode(expected,Bytes{1},{}));
}

void test_mtf() {
    begin_case("MTF 往返");
    Bytes random = make_random_bytes(4096, 13);
    check_bytes_equal(roundtrip_codec("mtf.v1", ByteView(random)), random, "随机");
    Bytes zeros(1024, 0);
    check_bytes_equal(roundtrip_codec("mtf.v1", ByteView(zeros)), zeros, "全零");
}

void test_context_mix() {
    begin_case("自研上下文混合与编码边界");
    auto& codec = CodecRegistry::instance().require("cm.v1");
    for (unsigned n : {0u, 1u, 2u, 31u, 32u, 33u, 39u, 63u, 255u, 16385u, 65540u}) {
        for (auto data : {make_random_bytes(n, n+7), make_text_bytes(n), Bytes(n, 0)}) {
            auto packed = encode_with("cm.v1", data);
            CHECK(packed == encode_with("cm.v1", data));
            CHECK(codec.decode(packed, {}, {}).data == data);
            packed.pop_back();
            CHECK_THROWS(codec.decode(packed, {}, {}));
        }
    }
    auto repeated = make_text_bytes(1u<<19);
    repeated[4567] ^= 1;
    CHECK(roundtrip_codec("cm.v1", repeated) == repeated);
    auto bad = encode_with("cm.v1", repeated);
    bad.push_back(0);
    CHECK_THROWS(codec.decode(bad, {}, {}));
    CHECK_THROWS(codec.decode(Bytes(8, 255), {}, {}));
    // Window wraparound and matches ending exactly on the last byte.
    auto data = make_random_bytes(32768, 731);
    auto copy = data;
    for (int i=0; i<6; ++i) data.insert(data.end(), copy.begin(), copy.end());
    CHECK(roundtrip_codec("lz77h.v1", data) == data);
    for (int period : {2, 3, 5, 9, 32}) {
        Bytes cycle(400*period);
        for (size_t i=0; i<cycle.size(); ++i) cycle[i] = uint8_t(i%period);
        CHECK(roundtrip_codec("bwt.v1", cycle) == cycle);
    }
}

void test_bwt() {
    begin_case("BWT 往返");
    const std::string sample = "banana";
    Bytes bytes(sample.begin(), sample.end());
    check_bytes_equal(roundtrip_codec("bwt.v1", ByteView(bytes)), bytes, "banana");
    for (std::size_t size : {1u, 2u, 3u, 5u, 64u, 999u}) {
        Bytes random = make_random_bytes(size, static_cast<std::uint32_t>(size * 17 + 1));
        check_bytes_equal(roundtrip_codec("bwt.v1", ByteView(random)), random, "随机块");
    }
    Bytes repeated(2000, 'A');
    check_bytes_equal(roundtrip_codec("bwt.v1", ByteView(repeated)), repeated, "重复块");
    Bytes text = make_text_bytes(20000);
    check_bytes_equal(roundtrip_codec("bwt.v1", ByteView(text)), text, "文本块");
}

void test_bcj() {
    begin_case("x86 BCJ 往返");
    for (std::size_t size : {0u, 1u, 4u, 5u, 6u, 64u, 1000u}) {
        Bytes random = make_random_bytes(size, static_cast<std::uint32_t>(size * 31 + 7));
        check_bytes_equal(roundtrip_codec("bcj.v1", ByteView(random)), random, "随机块");
    }

    // 构造带 CALL/JMP 的伪代码，转换后偏移应改变且可逆。
    Bytes code;
    for (int i = 0; i < 200; ++i) {
        code.push_back(0xE8);
        const std::uint32_t offset = static_cast<std::uint32_t>(i * 13 + 5);
        code.push_back(static_cast<std::uint8_t>(offset & 0xFF));
        code.push_back(static_cast<std::uint8_t>((offset >> 8) & 0xFF));
        code.push_back(static_cast<std::uint8_t>((offset >> 16) & 0xFF));
        code.push_back(static_cast<std::uint8_t>((offset >> 24) & 0xFF));
        code.push_back(0x90);
    }
    const Bytes encoded = encode_with("bcj.v1", ByteView(code));
    CHECK(encoded.size() == code.size() + 4);
    CHECK(encoded != code);
    check_bytes_equal(roundtrip_codec("bcj.v1", ByteView(code)), code, "CALL/JMP 代码");
}

void test_bcj_v2_metadata() {
    begin_case("x86 BCJ v2 长度入 metadata");
    ICodec& codec = CodecRegistry::instance().require("bcj.v2");
    // Text with no E8/E9 must be byte-identical in the payload; only metadata
    // carries the length.  This is the anti-false-hit contract.
    Bytes text;
    for (int i = 0; i < 500; ++i) {
        const std::string line = "the quick brown fox jumps over the lazy dog " +
            std::to_string(i) + "\n";
        text.insert(text.end(), line.begin(), line.end());
    }
    EncodeResult plain = codec.encode(ByteView(text), {});
    CHECK(plain.data == text);
    CHECK(plain.metadata.size() == 4);
    CHECK(roundtrip_codec("bcj.v2", ByteView(text)) == text);
    Bytes code;
    for (int i = 0; i < 200; ++i) {
        code.push_back(0xE8);
        const std::uint32_t offset = static_cast<std::uint32_t>(i * 13 + 5);
        for (int j = 0; j < 4; ++j) code.push_back(static_cast<std::uint8_t>(offset >> (8 * j)));
        code.push_back(0x90);
    }
    EncodeResult encoded = codec.encode(ByteView(code), {});
    CHECK(encoded.data.size() == code.size());
    CHECK(encoded.metadata.size() == 4);
    check_bytes_equal(roundtrip_codec("bcj.v2", ByteView(code)), code, "v2 CALL/JMP 代码");
}

void test_bitshuffle() {
    begin_case("BitShuffle 往返");
    for (const int block : {8, 16, 32, 64}) {
        CodecParams params{{"block", std::to_string(block)}};
        const std::size_t sizes[] = {0u, 1u, 7u, static_cast<std::size_t>(block),
                                     static_cast<std::size_t>(block + 3), 1000u};
        for (std::size_t size : sizes) {
            Bytes random = make_random_bytes(size, static_cast<std::uint32_t>(size * 7 + block));
            check_bytes_equal(roundtrip_codec("bitshuffle.v1", ByteView(random), params), random,
                              "随机块");
        }
    }
    CodecParams invalid{{"block", "7"}};
    CHECK_THROWS(roundtrip_codec("bitshuffle.v1", ByteView(Bytes{1, 2, 3}), invalid));
}

void test_wide_rans() {
    begin_case("Interleaved rANS and wide-window LZ");
    for (const auto id:{"rans.v2","lzrans.v2"}) {
        auto& codec=CodecRegistry::instance().require(id);
        auto verify=[&](const Bytes& raw) {
            auto encoded=encode_with(id,raw);
            check_bytes_equal(codec.decode(encoded,{},{}).data,raw,id);
            auto bad=encoded;
            bad.push_back(1);
            CHECK_THROWS(codec.decode(bad,{},{}));
            encoded.pop_back();
            CHECK_THROWS(codec.decode(encoded,{},{}));
        };
        for (unsigned i=0;i<24;++i) verify(make_random_bytes(i,83+i));
        for (unsigned n:{254,255,256,259,260,511,1024,8193,65535,1048576}) {
            verify(Bytes(n,77));
            verify(make_random_bytes(n,42));
            verify(make_text_bytes(n));
        }
        for (unsigned bits=1;bits<=8;++bits) {
            auto data=make_random_bytes(65537,bits);
            for (auto& x:data) x&=uint8_t((1u<<bits)-1);
            verify(data);
        }
        CHECK_THROWS(codec.decode(Bytes(10,255),{},{}));
    }
    auto first=make_random_bytes(131072,205);
    Bytes repeated=first;
    repeated.insert(repeated.end(),first.begin(),first.end());
    CHECK(encode_with("lzrans.v2",repeated).size()<first.size()*13/10);
    check_bytes_equal(roundtrip_codec("lzrans.v2",repeated,{{"lazy","0"}}),repeated,"long match");
    auto mixed=make_random_bytes(100000,198);
    for (size_t i=1000;i+900<mixed.size();i+=991)
        std::copy_n(mixed.begin(),900,mixed.begin()+i);
    check_bytes_equal(roundtrip_codec("lzrans.v2",mixed),mixed,"repeated offset");
    auto malformed=encode_with("rans.v2",Bytes{1,2,3,4,5,6,7,8});
    malformed[9]=malformed[6];
    CHECK_THROWS(CodecRegistry::instance().require("rans.v2").decode(malformed,{},{}));
    const auto crc=crc32c(mixed);
    for (size_t i=0;i<=17;++i)
        CHECK(crc32c_update(crc32c(ByteView(mixed).first(i)),ByteView(mixed).subspan(i))==crc);
}

void test_rans() {
    begin_case("静态 rANS 往返");
    const std::size_t sizes[] = {0u, 1u, 2u, 3u, 100u, 1000u, 10000u};
    for (std::size_t size : sizes) {
        Bytes random = make_random_bytes(size, static_cast<std::uint32_t>(size * 11 + 3));
        check_bytes_equal(roundtrip_codec("rans.v1", ByteView(random)), random, "随机块");
    }

    Bytes zeros(10000, 0);
    const Bytes zero_encoded = encode_with("rans.v1", ByteView(zeros));
    CHECK(zero_encoded.size() < zeros.size() / 10);
    check_bytes_equal(roundtrip_codec("rans.v1", ByteView(zeros)), zeros, "全零");

    Bytes text = make_text_bytes(50000);
    const Bytes text_encoded = encode_with("rans.v1", ByteView(text));
    CHECK(text_encoded.size() < text.size());
    check_bytes_equal(roundtrip_codec("rans.v1", ByteView(text)), text, "文本");
}

void test_dictionary() {
    begin_case("共享字典组件");
    const std::string hello = "hello";
    CHECK(base64_encode(ByteView(reinterpret_cast<const std::uint8_t*>(hello.data()),
                                  hello.size())) == "aGVsbG8=");
    const Bytes decoded = base64_decode("aGVsbG8=");
    CHECK(std::string(decoded.begin(), decoded.end()) == "hello");

    const std::string dictionary_text =
        "shared dictionary: AdaptiveCompress cross-file redundancy. "
        "重复的数据库字段、日志前缀与版本化文本。";
    const Bytes dictionary(
        reinterpret_cast<const std::uint8_t*>(dictionary_text.data()),
        reinterpret_cast<const std::uint8_t*>(dictionary_text.data()) + dictionary_text.size());
    CodecParams params{{"dict", base64_encode(ByteView(dictionary))}};

    Bytes empty;
    check_bytes_equal(roundtrip_codec("dict.v1", ByteView(empty), params), empty, "空输入");
    Bytes one{'X'};
    check_bytes_equal(roundtrip_codec("dict.v1", ByteView(one), params), one, "单字节");

    Bytes text;
    for (int i = 0; i < 200; ++i) {
        text.insert(text.end(), dictionary_text.begin(), dictionary_text.end());
    }
    check_bytes_equal(roundtrip_codec("dict.v1", ByteView(text), params), text, "重复文本");
    Bytes random = make_random_bytes(5000, 71);
    check_bytes_equal(roundtrip_codec("dict.v1", ByteView(random), params), random, "随机数据");
}

void test_lz77h() {
    begin_case("LZ77+Huffman 往返");
    for (const int level : {1, 6, 9}) {
        CodecParams params{{"level", std::to_string(level)}};
        Bytes empty;
        check_bytes_equal(roundtrip_codec("lz77h.v1", ByteView(empty), params), empty, "空");
        Bytes one = {42};
        check_bytes_equal(roundtrip_codec("lz77h.v1", ByteView(one), params), one, "单字节");
        Bytes text = make_text_bytes(120000);
        check_bytes_equal(roundtrip_codec("lz77h.v1", ByteView(text), params), text, "文本");
        Bytes random = make_random_bytes(60000, 19);
        check_bytes_equal(roundtrip_codec("lz77h.v1", ByteView(random), params), random, "随机");
        Bytes pattern;
        for (int i = 0; i < 20000; ++i) pattern.push_back("ABCD1234"[i % 8]);
        check_bytes_equal(roundtrip_codec("lz77h.v1", ByteView(pattern), params), pattern,
                          "周期");
    }

    // 压缩率粗检：重复文本应明显小于原始大小。
    Bytes text = make_text_bytes(100000);
    CodecParams params{{"level", "9"}};
    Bytes compressed = encode_with("lz77h.v1", ByteView(text), params);
    CHECK(compressed.size() < text.size() / 2);
}

void test_sha256() {
    begin_case("SHA-256 已知向量");
    const std::string abc = "abc";
    CHECK(sha256_hex(sha256(ByteView(reinterpret_cast<const std::uint8_t*>(abc.data()),
                                      abc.size()))) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(sha256_hex(sha256(ByteView{})) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    Bytes data = make_random_bytes(1000000, 41);
    const Sha256Digest first = sha256(ByteView(data));
    const Sha256Digest second = sha256(ByteView(data));
    CHECK(first == second);
    data[0] ^= 0x01u;
    CHECK(sha256(ByteView(data)) != first);
}

void test_chunker() {
    begin_case("分块器（固定 / FastCDC）");
    Bytes data = make_random_bytes(1u << 20, 43);

    // 固定分块
    ChunkerOptions fixed;
    fixed.kind = ChunkerKind::Fixed;
    fixed.chunk_size = 4096;
    const std::vector<std::size_t> fixed_sizes = split_chunks(ByteView(data), fixed);
    CHECK(fixed_sizes.size() == 256);
    std::uint64_t fixed_total = 0;
    for (const std::size_t size : fixed_sizes) {
        CHECK(size == 4096);
        fixed_total += size;
    }
    CHECK(fixed_total == data.size());

    // FastCDC：确定性、和一致、边界满足 min/max 约束
    ChunkerOptions cdc;
    cdc.kind = ChunkerKind::FastCdc;
    cdc.chunk_size = 8192;
    const ChunkerOptions normalized = normalize_chunker_options(cdc);
    Chunker chunker(normalized);
    const std::vector<std::size_t> first = split_chunks(ByteView(data), cdc);
    const std::vector<std::size_t> second = split_chunks(ByteView(data), cdc);
    CHECK(first == second);
    CHECK(first.size() > 32);
    std::uint64_t total = 0;
    for (std::size_t i = 0; i < first.size(); ++i) {
        total += first[i];
        if (i + 1 < first.size()) {
            CHECK(first[i] >= normalized.min_size);
            CHECK(first[i] <= normalized.max_size);
        }
    }
    CHECK(total == data.size());
    CHECK(chunker.window_size() == normalized.max_size);

    // 内容定义特性：在开头插入数据后，后续大部分边界整体平移。
    Bytes prefix = make_random_bytes(1000, 47);
    Bytes shifted = prefix;
    shifted.insert(shifted.end(), data.begin(), data.end());
    const std::vector<std::size_t> shifted_sizes = split_chunks(ByteView(shifted), cdc);

    std::set<std::size_t> original_boundaries;
    std::size_t position = 0;
    for (const std::size_t size : first) {
        position += size;
        if (position < data.size()) original_boundaries.insert(position);
    }
    std::set<std::size_t> shifted_boundaries;
    position = 0;
    for (const std::size_t size : shifted_sizes) {
        position += size;
        if (position < shifted.size()) shifted_boundaries.insert(position - prefix.size());
    }
    std::size_t stable = 0;
    std::size_t comparable = 0;
    for (const std::size_t boundary : original_boundaries) {
        if (boundary < normalized.max_size) continue;
        ++comparable;
        if (shifted_boundaries.count(boundary) != 0) ++stable;
    }
    CHECK(comparable > 0);
    CHECK(stable * 2 > comparable);

    // 流式读取结果与内存分块完全一致
    const fs::path directory = prepare_directory("chunker");
    const fs::path path = directory / "data.bin";
    write_file_bytes(path, data);
    ChunkStream stream(path, cdc);
    std::vector<std::size_t> streamed;
    ByteView block;
    while (stream.next(block)) streamed.push_back(block.size());
    CHECK(streamed == first);
    CHECK(stream.bytes_read() == data.size());

    // 空文件不产生数据块
    const fs::path empty_path = directory / "empty.bin";
    write_file_bytes(empty_path, {});
    ChunkStream empty_stream(empty_path, cdc);
    ByteView empty_block;
    CHECK(!empty_stream.next(empty_block));
}

void test_chains() {
    begin_case("计算图链往返");
    const std::vector<GraphChain> chains = {
        {GraphNode("rle.v1"), GraphNode("lz77h.v1", CodecParams{{"level", "6"}})},
        {GraphNode("delta.v1", CodecParams{{"width", "4"}}),
         GraphNode("lz77h.v1", CodecParams{{"level", "6"}})},
        {GraphNode("bwt.v1"), GraphNode("mtf.v1"), GraphNode("rle.v1"),
         GraphNode("lz77h.v1", CodecParams{{"level", "9"}})},
        {GraphNode("store.v1")},
    };
    for (const GraphChain& chain : chains) {
        validate_chain(chain);
        Bytes text = make_text_bytes(50000);
        ChainEncodeResult encoded = encode_chain(chain, ByteView(text));
        Bytes decoded = decode_chain(chain, ByteView(encoded.data), encoded.node_metadata);
        check_bytes_equal(decoded, text, chain_description(chain).c_str());
    }
}

void test_multistream() {
    begin_case("多流拓扑与逆向解码");
    const auto graph = graph_from_text(
        "x+y+z:join:out|a:delta.v1(width=1)->rans.v1:x|b:lz77h.v1:y|"
        "in:split:a+b+c|c:rle.v1:z");
    for (const auto size : {0u, 1u, 2u, 16385u}) {
        const Bytes input(size, 71);
        auto encoded = encode_chain(graph, input);
        CHECK(decode_chain(graph, encoded.data, encoded.node_metadata) == input);
        encoded.node_metadata[0].pop_back();
        CHECK_THROWS(decode_chain(graph, encoded.data, encoded.node_metadata));
    }
    CHECK_THROWS(graph_from_text("in:split:a+b|a+a:join:out"));
    CHECK_THROWS(graph_from_text("in:store.v1:out|a:rle.v1:b|b:mtf.v1:a"));
    CHECK_THROWS(graph_from_text("in:split:a+b|a:store.v1:out"));
    CHECK_THROWS(graph_from_text("in:dag.v1:out"));
    PlannerConfig config;
    config.beam_width = 1;
    BlockCompressor compressor(config);
    const auto bytes = make_text_bytes(9001);
    auto selected = compressor.compress(bytes);
    CHECK(decode_chain(selected.chain, selected.payload, selected.metadata) == bytes);
    std::vector<BlockCompressResult> reused;
    auto lengths = compressor.partition(bytes, 2, &reused);
    CHECK(reused.size() == lengths.size());
    std::size_t pos = 0;
    for (const auto& edge : reused) {
        auto restored = decode_chain(edge.chain, edge.payload, edge.metadata);
        CHECK(std::equal(restored.begin(), restored.end(), bytes.begin()+pos));
        pos += restored.size();
    }
    CHECK(pos == bytes.size());
    Bytes target(bytes.begin()+14, bytes.end());
    target.insert(target.begin()+41, 80, 0);
    CHECK(apply_patch(bytes, make_patch(bytes, target), target.size()) == target);
    CHECK_THROWS(apply_patch(bytes, Bytes{1, 2, 1}, 1));
    CHECK_THROWS(apply_patch(bytes, Bytes{0, 0}, 1));
    CHECK_THROWS(apply_patch(bytes, Bytes{3, 1}, 1));
    CHECK_THROWS(apply_patch(Bytes{1}, Bytes{1, 1, 1}, 1));
    CHECK(std::accumulate(lengths.begin(), lengths.end(), std::size_t(0)) == bytes.size());
}

void test_chain_text() {
    begin_case("计算图文本解析");
    const GraphChain chain = parse_chain("delta.v1(width=4) -> lz77h.v1(level=9)");
    CHECK(chain.size() == 2);
    CHECK(chain[0].codec == "delta.v1");
    CHECK(chain[0].params.get_int("width", 0) == 4);
    CHECK(chain[1].params.get_int("level", 0) == 9);
    CHECK(chain_to_text(chain) == "delta.v1(width=4)->lz77h.v1(level=9)");

    CHECK_NOTHROW(validate_chain(parse_chain("delta.v1(width=4)")));
    CHECK_NOTHROW(validate_chain(parse_chain("lz77h.v1(lazy=auto)")));
    CHECK_THROWS(validate_chain(parse_chain("delta.v1(width=abc)")));
    CHECK_THROWS(validate_chain(parse_chain("delta.v1(foo=1)")));
    CHECK_THROWS(validate_chain(parse_chain("lz77h.v1(level=9,unknown=1)")));
    CHECK_THROWS(validate_chain(parse_chain("delta.v1(width=0)")));
    CHECK_THROWS(validate_chain(parse_chain("delta.v1(width=9)")));
    CHECK_THROWS(validate_chain(parse_chain("lz77h.v1(level=10)")));
    CHECK_THROWS(validate_chain(parse_chain("bitshuffle.v1(block=7)")));
    CHECK_NOTHROW(validate_chain(parse_chain("bitshuffle.v1(block=32)")));

    CHECK_THROWS(parse_chain(""));
    CHECK_THROWS(parse_chain("delta.v1("));
    CHECK_THROWS(parse_chain("delta.v1->"));
    CHECK_THROWS(parse_chain("delta.v1(width)"));
    CHECK_THROWS(parse_chain("delta.v1(width=1)extra"));
}

void test_analyzer() {
    begin_case("特征分析");
    Bytes zeros(1000, 0);
    Features features = analyze(ByteView(zeros));
    CHECK(features.entropy == 0.0);
    CHECK(features.zero_ratio == 1.0);
    CHECK(features.run_ratio == 1.0);

    Bytes text = make_text_bytes(10000);
    Bytes ascii;
    const char* sentence =
        "The quick brown fox jumps over the lazy dog. Data compression is fun.\n";
    while (ascii.size() < 10000) {
        ascii.insert(ascii.end(), sentence, sentence + std::strlen(sentence));
    }
    Features text_features = analyze(ByteView(ascii));
    CHECK(text_features.entropy > 3.0 && text_features.entropy < 6.0);
    CHECK(text_features.text_ratio > 0.9);

    Features mixed_features = analyze(ByteView(text));
    CHECK(mixed_features.text_ratio > 0.5);

    Bytes random = make_random_bytes(10000, 23);
    Features random_features = analyze(ByteView(random));
    CHECK(random_features.entropy > 7.5);
    CHECK(!random_features.executable_hint);

    Bytes executable{'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00};
    executable.push_back(0xE8);
    executable.push_back(0x10);
    executable.push_back(0x00);
    executable.push_back(0x00);
    executable.push_back(0x00);
    Features executable_features = analyze(ByteView(executable));
    CHECK(executable_features.executable_hint);
}

// --------------------------------------------------------- archive tests
void create_sample_tree(const fs::path& root) {
    write_file_bytes(root / "hello.txt", Bytes{'H', 'e', 'l', 'l', 'o', ' ', 'A', 'C', 'P'});
    write_file_bytes(root / "empty.bin", {});
    write_file_bytes(root / "one.bin", Bytes{0x7F});
    write_file_bytes(root / "text.txt", make_text_bytes(30000));
    write_file_bytes(root / "random.bin", make_random_bytes(150000, 29));
    Bytes zeros(200000, 0);
    write_file_bytes(root / "zeros.bin", zeros);
    write_file_bytes(root / "nested" / "inner.txt", make_text_bytes(5000));
    write_file_bytes(root / "nested" / "中文文件.txt", make_text_bytes(1000));
}

void test_archive_roundtrip() {
    begin_case("归档端到端往返（各个压缩模式）");
    const fs::path workspace = prepare_directory("archive_roundtrip");
    const fs::path source = workspace / "source";
    create_sample_tree(source);

    struct ModeCase {
        CompressionMode mode;
        std::uint64_t chunk_size;
        ChunkerKind chunker;
        bool dedup;
        const char* name;
        int threads = 1;
    };
    const std::vector<ModeCase> cases = {
        {CompressionMode::Store, 1u << 20, ChunkerKind::Fixed, false, "store"},
        {CompressionMode::Fast, 1u << 20, ChunkerKind::Fixed, false, "fast"},
        {CompressionMode::Balanced, 1u << 20, ChunkerKind::Fixed, false, "balanced"},
        {CompressionMode::Auto, 1u << 20, ChunkerKind::Fixed, false, "auto"},
        {CompressionMode::Extreme, 1u << 20, ChunkerKind::Fixed, false, "extreme"},
        {CompressionMode::Balanced, 4096, ChunkerKind::Fixed, false, "balanced-4k-chunks"},
        {CompressionMode::Balanced, 16384, ChunkerKind::FastCdc, true, "balanced-cdc-dedup"},
        {CompressionMode::Fast, 4096, ChunkerKind::FastCdc, false, "fast-cdc-4k"},
        {CompressionMode::Balanced, 16384, ChunkerKind::Fixed, false, "balanced-parallel", 4},
    };

    for (const ModeCase& test_case : cases) {
        const std::string archive_path = path_to_utf8(workspace / (std::string("out_") +
                                                                  test_case.name + ".acp"));
        CompressOptions options; options.legacy_research_writer = true;
        options.mode = test_case.mode;
        options.level = 6;
        options.chunk_size = test_case.chunk_size;
        options.chunker = test_case.chunker;
        options.dedup = test_case.dedup;
        options.threads = test_case.threads;

        ArchiveWriter writer(archive_path, options, true);
        writer.add_path(source);
        const CompressReport report = writer.finish();
        CHECK(report.files == 8);
        CHECK(report.raw_bytes == 9 + 0 + 1 + 30000 + 150000 + 200000 + 5000 + 1000);

        ArchiveReader reader(archive_path);
        const ArchiveReader::VerifyReport verify_report = reader.verify();
        CHECK(verify_report.archive_checksum_ok);
        CHECK(verify_report.chunks == report.chunks);
        CHECK(verify_report.raw_bytes == report.raw_bytes);

        const fs::path output = workspace / (std::string("restore_") + test_case.name);
        std::error_code error;
        fs::remove_all(output, error);
        reader.extract_all(output, true, test_case.threads);

        const std::vector<fs::path> files = {
            fs::path("source") / "hello.txt",
            fs::path("source") / "empty.bin",
            fs::path("source") / "one.bin",
            fs::path("source") / "text.txt",
            fs::path("source") / "random.bin",
            fs::path("source") / "zeros.bin",
            fs::path("source") / "nested" / "inner.txt",
            fs::path("source") / "nested" / "中文文件.txt",
        };
        for (const fs::path& relative : files) {
            const Bytes expected = read_file_bytes(workspace / relative);
            const Bytes actual = read_file_bytes(output / relative);
            check_bytes_equal(actual, expected, path_to_utf8(relative).c_str());
        }
        CHECK(fs::is_directory(output / "source" / "nested"));

        // 随机访问：只读取 hello.txt。
        std::size_t hello_index = reader.summary().entries.size();
        for (std::size_t index = 0; index < reader.summary().entries.size(); ++index) {
            if (reader.summary().entries[index].path == "source/hello.txt") {
                hello_index = index;
                break;
            }
        }
        CHECK(hello_index < reader.summary().entries.size());
        if (hello_index < reader.summary().entries.size()) {
            const Bytes hello = reader.read_entry(hello_index);
            CHECK(hello.size() == 9);
            CHECK(std::string(hello.begin(), hello.end()) == "Hello ACP");
        }
    }

    // V2 全局字典表：文件由字典中的互不重复片段组成，LZ77 难以从文件内部
    // 找到匹配，而 dict.v1 可以直接引用字典。
    const Bytes dictionary = make_random_bytes(16384, 91);
    Bytes dictionary_file;
    for (int i = 0; i < 100; ++i) {
        const std::size_t offset = (static_cast<std::size_t>(i) * 131) % (dictionary.size() - 64);
        dictionary_file.insert(dictionary_file.end(),
                               dictionary.begin() + static_cast<std::ptrdiff_t>(offset),
                               dictionary.begin() + static_cast<std::ptrdiff_t>(offset + 64));
    }
    const fs::path dictionary_source = workspace / "dictionary_source";
    write_file_bytes(dictionary_source / "slices.bin", dictionary_file);

    CompressOptions dictionary_options; dictionary_options.legacy_research_writer = true;
    dictionary_options.mode = CompressionMode::Extreme;
    dictionary_options.chunk_size = 64 * 1024;
    dictionary_options.dictionary_b64 = base64_encode(ByteView(dictionary));
    const std::string dictionary_archive = path_to_utf8(workspace / "dictionary.acp");
    ArchiveWriter dictionary_writer(dictionary_archive, dictionary_options, true);
    dictionary_writer.add_path(dictionary_source);
    const CompressReport dictionary_report = dictionary_writer.finish();
    CHECK(dictionary_report.dictionary_bytes == dictionary.size());

    ArchiveReader dictionary_reader(dictionary_archive);
    CHECK(dictionary_reader.summary().version >= 2);
    CHECK(dictionary_reader.summary().dictionary_count == 1);
    CHECK(dictionary_reader.dictionaries().size() == 1);
    CHECK(dictionary_reader.dictionaries()[0] == dictionary);
    bool dictionary_graph = false;
    for (const GraphInfo& graph : dictionary_reader.summary().graphs) {
        if (!graph.chain.empty() && graph.chain[0].codec == "dict.v1") {
            dictionary_graph = true;
        }
    }
    CHECK(dictionary_graph);
    CHECK(dictionary_reader.verify().archive_checksum_ok);
    const fs::path dictionary_out = workspace / "dictionary_restore";
    dictionary_reader.extract_all(dictionary_out, true);
    check_bytes_equal(read_file_bytes(dictionary_out / "dictionary_source" / "slices.bin"),
                      dictionary_file, "V2 字典归档解压");
}

void test_dedup_archive() {
    begin_case("跨文件去重（CDC + SHA-256）");
    const fs::path workspace = prepare_directory("dedup");
    const fs::path source = workspace / "source";
    const Bytes base = make_text_bytes(300000);
    write_file_bytes(source / "a.txt", base);
    write_file_bytes(source / "b.txt", base);
    write_file_bytes(source / "c.txt", base);
    Bytes modified = base;
    modified.push_back('X');
    write_file_bytes(source / "d.txt", modified);
    write_file_bytes(source / "e.bin", make_random_bytes(100000, 53));

    CompressOptions options; options.legacy_research_writer = true;
    options.mode = CompressionMode::Balanced;
    options.chunker = ChunkerKind::FastCdc;
    options.chunk_size = 16384;
    options.dedup = true;

    const std::string archive = path_to_utf8(workspace / "dedup.acp");
    ArchiveWriter writer(archive, options, true);
    writer.add_path(source);
    const CompressReport report = writer.finish();
    CHECK(report.dedup_chunks > 0);
    CHECK(report.unique_chunks + report.dedup_chunks == report.chunks);
    CHECK(report.dedup_saved_bytes > 0);

    // 去重并行：引用决策串行，唯一块压缩并行；输出必须与串行逐字节一致。
    CompressOptions parallel_options = options;
    parallel_options.threads = 4;
    const std::string parallel_archive = path_to_utf8(workspace / "dedup_parallel.acp");
    ArchiveWriter parallel_writer(parallel_archive, parallel_options, true);
    parallel_writer.add_path(source);
    const CompressReport parallel_report = parallel_writer.finish();
    CHECK(parallel_report.chunks == report.chunks);
    CHECK(parallel_report.dedup_chunks == report.dedup_chunks);
    check_bytes_equal(read_file_bytes(parallel_archive), read_file_bytes(archive),
                      "去重并行归档");

    // 相同参数但关闭去重，归档应该更大。
    const std::string plain_archive = path_to_utf8(workspace / "plain.acp");
    options.dedup = false;
    ArchiveWriter plain_writer(plain_archive, options, true);
    plain_writer.add_path(source);
    const CompressReport plain_report = plain_writer.finish();
    CHECK(report.compressed_bytes < plain_report.compressed_bytes);
    CHECK(plain_report.dedup_chunks == 0);

    ArchiveReader reader(archive);
    const ArchiveReader::VerifyReport verify = reader.verify();
    CHECK(verify.archive_checksum_ok);
    CHECK(verify.chunks == report.chunks);

    const fs::path output = workspace / "restore";
    reader.extract_all(output, true);
    for (const char* name : {"a.txt", "b.txt", "c.txt", "d.txt", "e.bin"}) {
        const Bytes expected = read_file_bytes(source / name);
        const Bytes actual = read_file_bytes(output / "source" / name);
        check_bytes_equal(actual, expected, name);
    }

    // 增量追加：复用旧归档的数据块与去重引用，只压缩新增文件。
    const fs::path addition = workspace / "addition";
    const Bytes extra = make_text_bytes(120000);
    write_file_bytes(addition / "g.txt", extra);
    const std::string appended_archive = path_to_utf8(workspace / "appended.acp");
    CompressOptions append_options = parallel_options;
    ArchiveWriter appended_writer(appended_archive, append_options, true);
    appended_writer.import_archive(archive);
    appended_writer.add_path(addition);
    const CompressReport appended_report = appended_writer.finish();
    CHECK(appended_report.entries == report.entries + 2); // 新增目录 + 文件
    CHECK(appended_report.dedup_chunks >= report.dedup_chunks);

    ArchiveReader appended_reader(appended_archive);
    CHECK(appended_reader.verify().archive_checksum_ok);
    const fs::path appended_output = workspace / "appended_restore";
    appended_reader.extract_all(appended_output, true);
    check_bytes_equal(read_file_bytes(appended_output / "source" / "a.txt"), base,
                      "追加后旧文件");
    check_bytes_equal(read_file_bytes(appended_output / "addition" / "g.txt"), extra,
                      "追加后新文件");

    // 再次追加同一目录：路径/大小/mtime 未变的文件应复用，归档字节不变。
    const std::string same_archive = path_to_utf8(workspace / "same.acp");
    ArchiveWriter same_writer(same_archive, append_options, true);
    same_writer.import_archive(archive);
    same_writer.add_path(source);
    const CompressReport same_report = same_writer.finish();
    CHECK(same_report.entries == report.entries);
    check_bytes_equal(read_file_bytes(same_archive), read_file_bytes(archive),
                      "未变化文件复用");

    const auto timestamp = fs::last_write_time(source / "a.txt");
    Bytes edited = base;
    edited.back() ^= 1;
    write_file_bytes(source / "a.txt", edited);
    fs::last_write_time(source / "a.txt", timestamp);
    const auto strict_path = workspace / "strict.acp";
    ArchiveWriter strict(path_to_utf8(strict_path), append_options);
    strict.import_archive(archive);
    strict.add_path(source);
    strict.finish();
    ArchiveReader strict_reader(path_to_utf8(strict_path));
    strict_reader.extract_all(workspace / "strict_restore");
    CHECK(read_file_bytes(workspace / "strict_restore" / "source" / "a.txt") == edited);

    // 损坏的基线归档必须拒绝追加。
    Bytes corrupt = read_file_bytes(archive);
    corrupt.back() = static_cast<std::uint8_t>(corrupt.back() ^ 0xFF);
    const std::string corrupt_archive = path_to_utf8(workspace / "corrupt.acp");
    write_file_bytes(corrupt_archive, corrupt);
    ArchiveWriter corrupt_writer(path_to_utf8(workspace / "corrupt_out.acp"),
                                 append_options, true);
    CHECK_THROWS(corrupt_writer.import_archive(corrupt_archive));

    // 修改内容后追加：安全覆盖该条目，旧块仅在仍被其他条目引用时保留。
    Bytes changed = base;
    changed.push_back('Z');
    write_file_bytes(source / "a.txt", changed);
    const std::string changed_archive = path_to_utf8(workspace / "changed.acp");
    ArchiveWriter changed_writer(changed_archive, append_options, true);
    changed_writer.import_archive(archive);
    changed_writer.add_path(source);
    const CompressReport changed_report = changed_writer.finish();
    CHECK(changed_report.entries == report.entries);
    ArchiveReader changed_reader(changed_archive);
    CHECK(changed_reader.verify().archive_checksum_ok);
    const fs::path changed_output = workspace / "changed_restore";
    changed_reader.extract_all(changed_output, true);
    check_bytes_equal(read_file_bytes(changed_output / "source" / "a.txt"), changed,
                      "覆盖后的新文件");
    check_bytes_equal(read_file_bytes(changed_output / "source" / "b.txt"), base,
                      "覆盖后的共享旧文件");
}

void test_cluster() {
    begin_case("MinHash 文件聚类");
    const fs::path workspace = prepare_directory("cluster");
    const fs::path source = workspace / "source";
    const Bytes base = make_random_bytes(200000, 81);
    write_file_bytes(source / "base.txt", base);
    write_file_bytes(source / "same.txt", base);
    Bytes similar = base;
    for (std::size_t index = 0; index < similar.size(); index += 5000) {
        similar[index] = static_cast<std::uint8_t>(similar[index] ^ 0x5A);
    }
    write_file_bytes(source / "similar.txt", similar);
    write_file_bytes(source / "random1.bin", make_random_bytes(120000, 61));
    write_file_bytes(source / "random2.bin", make_random_bytes(120000, 67));
    write_file_bytes(source / "empty.txt", {});

    const std::vector<fs::path> files = {
        source / "base.txt",    source / "empty.txt",  source / "random1.bin",
        source / "random2.bin", source / "same.txt",   source / "similar.txt",
    };

    ClusterOptions options;
    options.shingle_size = 8;
    options.sketch_size = 128;
    options.threshold = 0.5;
    const ClusterResult result = cluster_files(source, files, options);
    const auto tree = maximum_file_tree(files);
    CHECK(tree.order.size() == files.size());
    CHECK(tree.edges.size()+1 == files.size());
    CHECK(tree.order[0] == 0 && tree.order[1] == 4);
    // Independent Kruskal oracle, including zero weight edges.
    std::vector<ClusterPair> pairs;
    for (std::size_t i=0; i<files.size(); ++i)
        for (std::size_t j=0; j<i; ++j)
            pairs.push_back({j,i,estimate_jaccard(result.sketches[j],result.sketches[i])});
    std::sort(pairs.begin(), pairs.end(), [](auto a, auto b){return a.similarity > b.similarity;});
    std::vector<std::size_t> labels(files.size());
    std::iota(labels.begin(), labels.end(), 0);
    double optimum = 0, achieved = 0;
    for (auto p : pairs) if (labels[p.a] != labels[p.b]) {
        auto from = labels[p.a], to = labels[p.b];
        for (auto& label : labels) if (label == from) label = to;
        optimum += p.similarity;
    }
    for (auto p : tree.edges) achieved += p.similarity;
    CHECK(std::abs(optimum-achieved) < 1e-9);
    CHECK(result.files.size() == files.size());
    CHECK(result.sketches[0].size() <= options.sketch_size);

    const double same_similarity =
        estimate_jaccard(result.sketches[0], result.sketches[4]);
    const double similar_similarity =
        estimate_jaccard(result.sketches[0], result.sketches[5]);
    const double random_similarity =
        estimate_jaccard(result.sketches[2], result.sketches[3]);
    CHECK(same_similarity > 0.99);
    CHECK(similar_similarity > 0.4);
    CHECK(random_similarity < 0.2);

    CHECK(result.files[0].cluster == result.files[4].cluster);
    CHECK(result.files[0].cluster == result.files[5].cluster);
    CHECK(result.files[2].cluster != result.files[3].cluster);
    CHECK(result.groups.size() >= 3);
    CHECK(result.files[1].cluster != result.files[0].cluster);

    const ClusterResult second = cluster_files(source, files, options);
    CHECK(second.total_pairs == result.total_pairs);
    CHECK(std::fabs(second.average_similarity - result.average_similarity) < 1e-12);
}

void test_archive_corruption() {
    begin_case("损坏检测与路径安全");
    const fs::path workspace = prepare_directory("corruption");
    const fs::path source = workspace / "source";
    create_sample_tree(source);

    const std::string archive_path = path_to_utf8(workspace / "test.acp");
    CompressOptions options; options.legacy_research_writer = true;
    options.mode = CompressionMode::Balanced;
    ArchiveWriter writer(archive_path, options, true);
    writer.add_path(source);
    writer.finish();

    // 复制并破坏数据段中的一个字节，校验应该失败。
    const std::string corrupt_path = path_to_utf8(workspace / "corrupt.acp");
    {
        Bytes archive = read_file_bytes(path_from_utf8(archive_path));
        const std::size_t offset = std::min<std::size_t>(archive.size() - 1, 600);
        archive[offset] ^= 0xFFu;
        write_file_bytes(path_from_utf8(corrupt_path), archive);
    }
    CHECK_THROWS({
        ArchiveReader reader(corrupt_path);
        reader.verify();
    });

    const auto collision = workspace / "race.acp";
    const auto sentinel = workspace / "race.acp.tmp";
    const Bytes original{1, 2, 3};
    write_file_bytes(sentinel, original);
    ArchiveWriter first(path_to_utf8(collision), options);
    first.add_path(source);
    write_file_bytes(collision, original);
    CHECK_THROWS(first.finish());
    CHECK(read_file_bytes(collision) == original);
    CHECK(read_file_bytes(sentinel) == original);

    // 路径穿越必须被拒绝。
    CHECK_THROWS(safe_relative_path("../evil.txt"));
    CHECK_THROWS(safe_relative_path("a/../../evil.txt"));
    CHECK_THROWS(safe_relative_path("C:/Windows/evil.txt"));
    CHECK(safe_relative_path("a/b/c.txt") == fs::path("a") / "b" / "c.txt");
}

void test_archive_helpers() {
    begin_case("归档路径工具");
    CHECK(normalize_archive_path("a\\\\b//c/") == "a/b/c");
    CHECK(join_archive_path("root", "child") == "root/child");
    CHECK(normalize_archive_path("./root") == "root");
}

} // namespace

void test_solid_archive() {
    begin_case("V3 固实分组");
    const fs::path workspace = prepare_directory("solid_archive");
    const fs::path source = workspace / "source";
    fs::create_directories(source);
    const Bytes alpha{'a', 'l', 'p', 'h', 'a', '\n'};
    const Bytes beta{'b', 'e', 't', 'a', '\n'};
    write_file_bytes(path_to_utf8(source / "a.txt"), alpha);
    write_file_bytes(path_to_utf8(source / "b.txt"), beta);
    write_file_bytes(path_to_utf8(source / "c.txt"), Bytes(2048, 'c'));

    CompressOptions options; options.legacy_research_writer = true;
    options.mode = CompressionMode::Balanced;
    options.chunk_size = 1u << 20;
    options.solid_threshold = 4096;
    const std::string archive = path_to_utf8(workspace / "solid.acp");
    ArchiveWriter writer(archive, options, true);
    writer.add_path(source);
    const CompressReport report = writer.finish();
    CHECK(report.chunks == 1);
    CHECK(report.entries == 4);
    CHECK(report.files == 3);
    CHECK(report.solid_groups == 1);
    CHECK(report.solid_files == 3);

    ArchiveReader reader(archive);
    CHECK(reader.summary().version == 3);
    CHECK(reader.summary().chunk_count == 1);
    CHECK(reader.summary().entries.size() == 4);
    CHECK(reader.summary().entries[1].solid_offset == 0);
    CHECK(reader.summary().entries[2].solid_offset > 0);
    CHECK(reader.summary().solid_file_count == 3);
    CHECK(reader.summary().solid_group_count == 1);
    CHECK(reader.read_entry(1) == alpha);
    CHECK(reader.read_entry(2) == beta);
    CHECK(reader.matches_file(2, source / "b.txt"));
    const auto destination = workspace / "restore";
    reader.extract_entry(2, destination);
    write_file_bytes(destination / "source" / "b.txt", alpha);
    Bytes broken = read_file_bytes(path_from_utf8(archive));
    broken[reader.summary().data_offset] ^= 1;
    write_file_bytes(path_from_utf8(archive), broken);
    CHECK_THROWS(reader.extract_entry(2, destination, true));
    CHECK(read_file_bytes(destination / "source" / "b.txt") == alpha);
    broken[reader.summary().data_offset] ^= 1;
    write_file_bytes(path_from_utf8(archive), broken);
    CHECK(reader.read_entry(3) == Bytes(2048, 'c'));
}

void test_solid_dedup() {
    begin_case("V3 固实重复文件去重");
    const fs::path workspace = prepare_directory("solid_dedup");
    const fs::path source = workspace / "source";
    fs::create_directories(source);
    const Bytes content{'d', 'u', 'p', 'l', 'i', 'c', 'a', 't', 'e', '\n'};
    const Bytes other{'o', 't', 'h', 'e', 'r', '\n'};
    write_file_bytes(path_to_utf8(source / "a.txt"), content);
    write_file_bytes(path_to_utf8(source / "a2.txt"), content);
    write_file_bytes(path_to_utf8(source / "b.txt"), other);

    CompressOptions options; options.legacy_research_writer = true;
    options.mode = CompressionMode::Balanced;
    options.chunk_size = 1u << 20;
    options.solid_threshold = 4096;
    options.dedup = true;
    const std::string archive = path_to_utf8(workspace / "dup.acp");
    ArchiveWriter writer(archive, options, true);
    writer.add_path(source);
    const CompressReport report = writer.finish();
    CHECK(report.entries == 4);
    CHECK(report.files == 3);
    CHECK(report.solid_groups == 1);
    CHECK(report.solid_files == 2);

    ArchiveReader reader(archive);
    CHECK(reader.summary().chunk_count == 1);
    CHECK(reader.read_entry(1) == content);
    CHECK(reader.read_entry(2) == content);
    CHECK(reader.read_entry(3) == other);
}

void test_g5_frozen_prefix_scope() {
    begin_case("G5 frozen8 proper-prefix scope, real cache and positive control");
    if (!CodecRegistry::instance().find("zstd.v1")) return;
    const GraphChain baseline = graph_from_text(frozen8::chains[frozen8::zstd5]);
    const auto& language = frozen8::chains;
    std::set<std::string> identities;
    for (auto chain : language) {
        const auto parsed = graph_from_text(chain);
        CHECK(chain_to_text(parsed) == chain);
        CHECK(identities.insert(chain_key(parsed)).second);
    }
    Bytes raw(8201);
    for (std::size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<std::uint8_t>((i / 7) + i % 31);
    const auto sample = ByteView(raw).subspan(64, 1024);
    const PrefixCacheConfig raw_config{"g5-prefix-test-v1", sha256_hex(sha256(raw)), 0, raw.size()};
    const PrefixCacheConfig sample_config{"g5-prefix-test-v1", sha256_hex(sha256(sample)), 64, 1088};
    auto check = [](const GraphChain& chain, ByteView view, PrefixEncodeCache& cache) {
        auto clean = encode_chain(chain, view);
        auto cached = encode_chain_cached(chain, view, cache);
        CHECK(clean.data == cached.data && clean.node_metadata == cached.node_metadata &&
              clean.total_metadata_bytes == cached.total_metadata_bytes);
        const auto restored = decode_chain(chain, cached.data, cached.node_metadata);
        CHECK(std::equal(view.begin(), view.end(), restored.begin(), restored.end()));
    };
    PrefixEncodeCache vocabulary(raw_config);
    for (const auto text : language) check(graph_from_text(text), raw, vocabulary);
    CHECK(vocabulary.stats().hits == 0);
    CHECK(vocabulary.stats().full_chain_encodes == 8);
    CHECK(vocabulary.stats().lookups == 4 && vocabulary.stats().prefix_stores == 4);
    std::uint64_t sample_hits = 0;
    unsigned pairs = 0;
    for (const auto text : language) {
        const auto chain = graph_from_text(text);
        if (chain_to_text(chain) == chain_to_text(baseline) ||
            chain.front().codec == "store.v1") continue;
        PrefixEncodeCache on(sample_config); // build, input range, and bytes scoped
        check(baseline, sample, on);
        check(chain, sample, on);
        CHECK(on.stats().full_chain_encodes == 2);
        sample_hits += on.stats().hits;
        ++pairs;
    }
    CHECK(pairs == 6 && sample_hits == 0);
    PrefixEncodeCache positive(sample_config);
    const auto transform = graph_from_text("delta.v1(width=1)->zstd.v1(level=3)");
    check(transform, sample, positive);
    check(graph_from_text("delta.v1(width=1)->zstd.v1(level=5)"), sample, positive);
    CHECK(positive.stats().hits == 1 && positive.stats().full_chain_encodes == 1);
    PrefixEncodeCache other_domain(raw_config);
    CHECK(positive.prefix_key(GraphChain{transform.front()}) !=
          other_domain.prefix_key(GraphChain{transform.front()}));
    std::cout << "G5_PREFIX_SCOPE {\"language\":\"g6-frozen8-v1\","
              << "\"vocabulary_off_on_equal\":true,\"vocabulary_candidates\":8,"
              << "\"vocabulary_hits\":" << vocabulary.stats().hits
              << ",\"sample_pairs\":" << pairs << ",\"sample_hits\":" << sample_hits
              << ",\"positive_control_hits\":" << positive.stats().hits
              << ",\"online_full_per_block\":1}\n";
}

int main() {
    try {
        register_builtin_codecs();
        std::cout << "AdaptiveCompress 测试开始\n";

        test_crc32c();
        test_varint();
        test_bit_io();
        test_sha256();
        test_rle();
        test_g42_serial_primitives_contract();
        test_delta();
        test_g42_delta_contract();
        test_g42_zstd_contract();
        test_g5_frozen_prefix_scope();
        test_g42_dag_contract();
        test_unified();
        test_global_graph();
        test_regions();
        test_cjk();
        test_stride_planes();
        test_sparse_bases();
        test_reuse_signatures();
        test_frame_reuse();
        test_mtf();
        test_context_mix();
        test_bwt();
    test_bcj();
    test_bcj_v2_metadata();
        test_bitshuffle();
        test_rans();
        test_wide_rans();
        test_dictionary();
        test_lz77h();
        test_chunker();
        test_chains();
        test_multistream();
        test_chain_text();
        test_analyzer();
        test_archive_helpers();
        test_archive_roundtrip();
        test_dedup_archive();
        test_cluster();
        test_archive_corruption();
        test_solid_archive();
        test_solid_dedup();

        std::cout << "\n测试用例: " << g_cases << "，检查点: " << g_checks
                  << "，失败: " << g_failures << "\n";
        if (g_failures == 0) {
            std::cout << "全部通过。\n";
            return 0;
        }
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "测试异常终止: " << error.what() << "\n";
        return 2;
    }
}
