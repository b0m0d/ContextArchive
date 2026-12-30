#include "ac/profile.hpp"
#include "ac/pipeline.hpp"

#include "ac/registry.hpp"

#include <algorithm>

namespace ac {

std::string chain_key(const GraphChain& chain) {
    std::string key;
    for (const GraphNode& node : chain) {
        key += node.codec;
        key += '(';
        key += node.params.key();
        key += ')';
        key += ';';
    }
    return key;
}

std::string chain_description(const GraphChain& chain) {
    std::string text;
    for (const GraphNode& node : chain) {
        if (!text.empty()) text += " -> ";
        text += node.codec;
        if (!node.params.values().empty()) {
            text += '[';
            bool first = true;
            for (const auto& [name, value] : node.params.values()) {
                if (!first) text += ',';
                first = false;
                text += name;
                text += '=';
                if (name == "dict" && value.size() > 32) {
                    text += '<';
                    text += std::to_string(value.size());
                    text += " chars>";
                } else if (name == "dict" && value.size() > 2 && value[0] == '@' &&
                           value[1] == 'd') {
                    text += "<global dict " + value.substr(2) + ">";
                } else {
                    text += value;
                }
            }
            text += ']';
        }
    }
    return text;
}

namespace {

bool value_allowed(const std::string& value, const std::string& allowed) {
    std::size_t start = 0;
    while (start <= allowed.size()) {
        const std::size_t comma = allowed.find(',', start);
        const std::string item = allowed.substr(
            start, comma == std::string::npos ? std::string::npos : comma - start);
        if (item == value) return true;
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return false;
}

} // namespace

void validate_chain(const GraphChain& chain) {
    if (chain.empty()) fail("计算图不能为空");
    for (const GraphNode& node : chain) {
        const ICodec& codec = CodecRegistry::instance().require(node.codec);
        const CodecDescriptor descriptor = codec.describe();
        if (!descriptor.invertible) {
            fail("计算图包含不可逆组件: " + node.codec);
        }
        for (const auto& [name, value] : node.params.values()) {
            const ParamSpec* spec = nullptr;
            for (const ParamSpec& candidate : descriptor.params) {
                if (candidate.name == name) {
                    spec = &candidate;
                    break;
                }
            }
            if (spec == nullptr) {
                fail("组件 " + node.codec + " 不支持参数 " + name);
            }
            if (spec->type == "int") {
                long long number = 0;
                try {
                    std::size_t consumed = 0;
                    number = std::stoll(value, &consumed);
                    if (consumed != value.size()) throw std::invalid_argument("trailing");
                } catch (const std::exception&) {
                    fail("组件 " + node.codec + " 的参数 " + name + " 不是合法整数: " + value);
                }
                if (!spec->min_value.empty() && number < std::stoll(spec->min_value)) {
                    fail("组件 " + node.codec + " 的参数 " + name + " 小于最小值 " +
                         spec->min_value + ": " + value);
                }
                if (!spec->max_value.empty() && number > std::stoll(spec->max_value)) {
                    fail("组件 " + node.codec + " 的参数 " + name + " 大于最大值 " +
                         spec->max_value + ": " + value);
                }
                if (!spec->allowed_values.empty() && !value_allowed(value, spec->allowed_values)) {
                    fail("组件 " + node.codec + " 的参数 " + name + " 不在允许取值 [" +
                         spec->allowed_values + "]: " + value);
                }
            } else if (spec->type == "bool") {
                const std::string allowed = spec->allowed_values.empty()
                    ? "true,false,1,0,yes,no,auto"
                    : spec->allowed_values;
                if (!value_allowed(value, allowed)) {
                    fail("组件 " + node.codec + " 的参数 " + name + " 不是合法布尔值: " + value);
                }
            }
        }
    }
}

ChainEncodeResult encode_chain(const GraphChain& chain, ByteView input) {
    profile::Timer timer(profile::encode);
    validate_chain(chain);

    ChainEncodeResult result;
    Bytes current;
    ByteView source = input;

    for (const GraphNode& node : chain) {
        ICodec& codec = CodecRegistry::instance().require(node.codec);
        EncodeResult step = codec.encode(source, node.params);
        result.total_metadata_bytes += step.metadata.size();
        result.node_metadata.push_back(std::move(step.metadata));
        current = std::move(step.data);
        source = ByteView(current);
    }

    result.data = std::move(current);
    return result;
}

namespace {
std::size_t cache_value_bytes(const PrefixCacheValue& value) {
    std::size_t total = value.data.size();
    for (const Bytes& meta : value.metadata) total += meta.size();
    return total;
}
} // namespace

PrefixEncodeCache::PrefixEncodeCache(PrefixCacheConfig config) : config_(std::move(config)) {
    if (config_.max_entries == 0) config_.max_entries = 1;
    if (config_.max_bytes == 0) config_.max_bytes = 1;
}

std::string PrefixEncodeCache::prefix_key(const GraphChain& prefix) const {
    std::string key = config_.executor_version;
    key += "|range=" + std::to_string(config_.input_begin) + "-" + std::to_string(config_.input_end);
    key += "|input_sha256=" + config_.input_sha256;
    key += "|external_state=none";
    key += "|prefix=" + chain_key(prefix);
    key += "|codec_versions=";
    for (const GraphNode& node : prefix) {
        const ICodec& codec = CodecRegistry::instance().require(node.codec);
        key += node.codec + ":" + std::to_string(codec.describe().version) + ";";
    }
    return key;
}

bool PrefixEncodeCache::lookup(const std::string& key, PrefixCacheValue& out) {
    ++stats_.lookups;
    auto found = index_.find(key);
    if (found == index_.end()) {
        ++stats_.misses;
        return false;
    }
    ++stats_.hits;
    lru_.splice(lru_.begin(), lru_, found->second);
    out = found->second->value;
    return true;
}

void PrefixEncodeCache::store(const std::string& key, PrefixCacheValue value) {
    ++stats_.prefix_stores;
    const std::size_t incoming = cache_value_bytes(value);
    if (incoming > config_.max_bytes) {
        ++stats_.evictions; // policy: oversized prefix is never admitted
        return;
    }
    auto found = index_.find(key);
    if (found != index_.end()) {
        bytes_ -= cache_value_bytes(found->second->value);
        found->second->value = std::move(value);
        bytes_ += incoming;
        lru_.splice(lru_.begin(), lru_, found->second);
    } else {
        while (!lru_.empty() &&
               (lru_.size() >= config_.max_entries || bytes_ + incoming > config_.max_bytes)) {
            const Entry& victim = lru_.back();
            bytes_ -= cache_value_bytes(victim.value);
            index_.erase(victim.key);
            lru_.pop_back();
            ++stats_.evictions;
        }
        Entry entry{key, std::move(value)};
        lru_.push_front(std::move(entry));
        index_.emplace(key, lru_.begin());
        bytes_ += incoming;
    }
    stats_.peak_entries = std::max(stats_.peak_entries, lru_.size());
    stats_.peak_bytes = std::max(stats_.peak_bytes, bytes_);
}

void PrefixEncodeCache::record_candidate(bool started_from_raw, std::size_t nodes_executed) {
    ++stats_.candidate_encodes;
    stats_.nodes_encoded += nodes_executed;
    if (started_from_raw) ++stats_.full_chain_encodes;
}

ChainEncodeResult encode_chain_cached(const GraphChain& chain, ByteView input,
                                      PrefixEncodeCache& cache) {
    profile::Timer timer(profile::encode);
    validate_chain(chain);
    ChainEncodeResult result;
    Bytes current;
    ByteView source = input;
    std::size_t start = 0;
    const std::size_t proper = chain.size() > 0 ? chain.size() - 1 : 0;
    const std::size_t max_prefix = std::min(proper, cache.depth_limit());
    for (std::size_t length = max_prefix; length >= 1; --length) {
        GraphChain prefix(chain.begin(), chain.begin() + static_cast<std::ptrdiff_t>(length));
        PrefixCacheValue hit;
        if (cache.lookup(cache.prefix_key(prefix), hit)) {
            current = std::move(hit.data);
            result.node_metadata = std::move(hit.metadata);
            for (const Bytes& meta : result.node_metadata) result.total_metadata_bytes += meta.size();
            source = current;
            start = length;
            break;
        }
    }
    std::size_t nodes_executed = 0;
    for (std::size_t i = start; i < chain.size(); ++i) {
        ICodec& codec = CodecRegistry::instance().require(chain[i].codec);
        EncodeResult step = codec.encode(source, chain[i].params);
        ++nodes_executed;
        result.total_metadata_bytes += step.metadata.size();
        result.node_metadata.push_back(std::move(step.metadata));
        current = std::move(step.data);
        source = ByteView(current);
        const std::size_t produced = i + 1;
        if (produced < chain.size() && produced <= cache.depth_limit()) {
            GraphChain prefix(chain.begin(), chain.begin() + static_cast<std::ptrdiff_t>(produced));
            PrefixCacheValue value;
            value.data = current;
            value.metadata = result.node_metadata;
            cache.store(cache.prefix_key(prefix), std::move(value));
        }
    }
    cache.record_candidate(start == 0, nodes_executed);
    result.data = std::move(current);
    return result;
}

Bytes decode_chain(const GraphChain& chain, ByteView input,
                   const std::vector<Bytes>& node_metadata, Bytes previous) {
    profile::Timer timer(profile::decode);
    validate_chain(chain);
    if (node_metadata.size() != chain.size()) {
        fail("计算图元数据数量与节点数不一致");
    }

    if (chain.empty()) return Bytes(input.begin(),input.end());
    Bytes current;
    ByteView source=input;
    for (std::size_t index = chain.size(); index-- > 0;) {
        ICodec& codec = CodecRegistry::instance().require(chain[index].codec);
        DecodeResult step = codec.decode_reuse(source, ByteView(node_metadata[index]),
                                               chain[index].params, std::move(previous));
        current = std::move(step.data);
        source=current;
    }
    return current;
}

Bytes serialize_metadata(const std::vector<Bytes>& metadata) {
    Bytes blob;
    for (const Bytes& item : metadata) {
        put_bytes32(blob, ByteView(item));
    }
    return blob;
}

std::vector<Bytes> deserialize_metadata(ByteView blob, std::size_t node_count) {
    Reader reader(blob);
    std::vector<Bytes> metadata;
    metadata.reserve(node_count);
    for (std::size_t i = 0; i < node_count; ++i) {
        const ByteView value = reader.bytes(reader.u32());
        metadata.emplace_back(value.begin(), value.end());
    }
    reader.expect_end();
    return metadata;
}

namespace {

std::string trim_copy(std::string_view text) {
    const std::size_t begin = text.find_first_not_of(" \t\r\n");
    if (begin == std::string_view::npos) return {};
    const std::size_t end = text.find_last_not_of(" \t\r\n");
    return std::string(text.substr(begin, end - begin + 1));
}

GraphNode parse_node_text(std::string_view token) {
    const std::string text = trim_copy(token);
    if (text.empty()) fail("计算图中存在空节点");

    const std::size_t open = text.find('(');
    std::string codec_id = trim_copy(open == std::string::npos ? text : text.substr(0, open));
    if (codec_id.empty()) fail("计算图节点缺少组件 ID");
    for (const char character : codec_id) {
        const bool valid = (character >= 'a' && character <= 'z') ||
                           (character >= 'A' && character <= 'Z') ||
                           (character >= '0' && character <= '9') || character == '.' ||
                           character == '_' || character == '-';
        if (!valid) fail("组件 ID 包含非法字符: " + codec_id);
    }

    std::map<std::string, std::string> values;
    if (open != std::string::npos) {
        const std::size_t close = text.find(')', open);
        if (close == std::string::npos) fail("计算图节点缺少右括号: " + text);
        const std::string payload = text.substr(open + 1, close - open - 1);
        std::size_t start = 0;
        while (start <= payload.size()) {
            const std::size_t comma = payload.find(',', start);
            const std::string pair = trim_copy(payload.substr(
                start, comma == std::string::npos ? std::string::npos : comma - start));
            if (!pair.empty()) {
                const std::size_t equals = pair.find('=');
                if (equals == std::string::npos) {
                    fail("参数缺少等号（应为 key=value）: " + pair);
                }
                const std::string name = trim_copy(pair.substr(0, equals));
                const std::string value = trim_copy(pair.substr(equals + 1));
                if (name.empty() || value.empty()) fail("参数名或参数值为空: " + pair);
                values[name] = value;
            }
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
        if (!trim_copy(text.substr(close + 1)).empty()) {
            fail("计算图节点右括号后存在多余字符: " + text);
        }
    }
    return GraphNode(codec_id, CodecParams(std::move(values)));
}

} // namespace

GraphChain parse_chain(std::string_view text) {
    GraphChain chain;
    std::size_t start = 0;
    for (;;) {
        const std::size_t arrow = text.find("->", start);
        const std::string token = trim_copy(text.substr(
            start, arrow == std::string_view::npos ? std::string_view::npos : arrow - start));
        if (token.empty()) fail("计算图中存在空节点");
        chain.push_back(parse_node_text(token));
        if (arrow == std::string_view::npos) break;
        start = arrow + 2;
    }
    return chain;
}

std::string chain_to_text(const GraphChain& chain) {
    std::string text;
    for (const GraphNode& node : chain) {
        if (!text.empty()) text += "->";
        text += node.codec;
        const auto& values = node.params.values();
        if (!values.empty()) {
            text += '(';
            bool first = true;
            for (const auto& [name, value] : values) {
                if (!first) text += ',';
                first = false;
                text += name;
                text += '=';
                text += value;
            }
            text += ')';
        }
    }
    return text;
}

} // namespace ac
