// Store 组件：原始存储（恒等变换）。
//
// 用于高熵、不可压缩数据，避免压缩后体积膨胀。
#include "ac/registry.hpp"

namespace ac {
namespace {

class StoreCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "store.v1";
        d.name = "Store";
        d.kind = CodecKind::Store;
        d.version = 1;
        d.invertible = true;
        d.description = "原始存储，不做任何变换；用于不可压缩数据。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        EncodeResult result;
        result.data.assign(input.begin(), input.end());
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams& params) override {
        return decode_reuse(input,metadata,params,{});
    }
    DecodeResult decode_reuse(ByteView input, ByteView, const CodecParams&, Bytes previous) override {
        DecodeResult result{std::move(previous)};
        result.data.assign(input.begin(), input.end());
        return result;
    }
};

} // namespace

void register_store_codec() {
    CodecRegistry::instance().add(std::make_unique<StoreCodec>());
}

} // namespace ac
