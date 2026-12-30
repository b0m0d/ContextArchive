#include "ac/registry.hpp"
#include "codecs/cjk.hpp"
#include "codecs/deflate_tokens.hpp"

#include <algorithm>

namespace ac {

namespace {
bool g_registered = false;
}

// 各组件源文件提供的注册入口。
void register_cm_codec();
void register_store_codec();
#ifdef AC_XF_WITH_LZMA
void register_lzma2_codec();
#endif
#ifdef AC_WITH_ZSTD
void register_zstd_codec();
#endif
void register_rle_codec();
void register_delta_codec();
void register_lz77h_codec();
void register_bwt_codec();
void register_mtf_codec();
void register_bcj_codec();
void register_bitshuffle_codec();
void register_rans_codec();
void register_dict_codec();
void register_dag_codec();
void register_wrt_codec();
void register_jsoncols_codec();
void register_jsonorder_codec();
void register_jsonorder_v2_codec();
void register_jsonorder_v3_codec();
void register_jsonarray_codec();
void register_recordcols_codec();
void register_pagereorder_codec();
void register_xmill_codec();

std::string_view to_string(CodecKind kind) {
    switch (kind) {
        case CodecKind::Transform: return "Transform";
        case CodecKind::Dictionary: return "Dictionary";
        case CodecKind::Entropy: return "Entropy";
        case CodecKind::Complete: return "Complete";
        case CodecKind::Store: return "Store";
        case CodecKind::Container: return "Container";
    }
    return "Unknown";
}

std::string CodecParams::key() const {
    std::string result;
    for (const auto& [name, value] : values_) {
        result += name;
        result += '=';
        result += value;
        result += ';';
    }
    return result;
}

CodecRegistry& CodecRegistry::instance() {
    static CodecRegistry registry;
    return registry;
}

void CodecRegistry::add(std::unique_ptr<ICodec> codec) {
    if (!codec) fail("注册了空组件");
    const std::string id = codec->describe().id;
    if (codecs_.count(id) != 0) fail("组件 ID 重复注册: " + id);
    codecs_.emplace(id, std::move(codec));
}

bool CodecRegistry::remove(std::string_view id) {
    return codecs_.erase(std::string(id)) != 0;
}

ICodec* CodecRegistry::find(std::string_view id) const {
    auto it = codecs_.find(std::string(id));
    return it == codecs_.end() ? nullptr : it->second.get();
}

ICodec& CodecRegistry::require(std::string_view id) const {
    ICodec* codec = find(id);
    if (!codec) fail("未知的压缩组件: " + std::string(id));
    return *codec;
}

std::vector<CodecDescriptor> CodecRegistry::descriptors() const {
    std::vector<CodecDescriptor> result;
    result.reserve(codecs_.size());
    for (const auto& [id, codec] : codecs_) {
        (void)id;
        result.push_back(codec->describe());
    }
    std::sort(result.begin(), result.end(),
              [](const CodecDescriptor& a, const CodecDescriptor& b) { return a.id < b.id; });
    return result;
}

void register_builtin_codecs() {
    if (g_registered) return;
    g_registered = true;
    register_store_codec();
    register_cm_codec();
#ifdef AC_XF_WITH_LZMA
    register_lzma2_codec();
#endif
#ifdef AC_WITH_ZSTD
    register_zstd_codec();
#endif
    register_rle_codec();
    register_delta_codec();
    CodecRegistry::instance().add(std::make_unique<CjkCodec>());
    CodecRegistry::instance().add(std::make_unique<tokenflate::Codec>());
    CodecRegistry::instance().add(std::make_unique<tokenflate::Codec>(true));
    register_lz77h_codec();
    register_bwt_codec();
    register_mtf_codec();
    register_bcj_codec();
    register_bitshuffle_codec();
    register_rans_codec();
    register_dict_codec();
    register_dag_codec();
    register_wrt_codec();
    register_jsoncols_codec();
    register_jsonorder_codec();
    register_jsonorder_v2_codec();
    register_jsonorder_v3_codec();
    register_jsonarray_codec();
    register_recordcols_codec();
    register_pagereorder_codec();
    register_xmill_codec();
}

} // namespace ac
