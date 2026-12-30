#include "ac/pipeline.hpp"
#include "ac/registry.hpp"

#include <algorithm>
#include <set>
#include "typed_streams.hpp"
#include "open_structure.hpp"
#include "container_streams.hpp"

namespace ac {
namespace {

using Names = std::vector<std::string>;
struct Step {
    Names inputs;
    Names outputs;
    GraphChain chain;
    std::string op;
    bool scalar = false;
    bool split = false;
    bool join = false;
};

Names fields(std::string_view text, char separator) {
    Names parts;
    for (;;) {
        const auto end = text.find(separator);
        if (end == 0 || text.empty()) fail("计算图包含空字段");
        parts.emplace_back(text.substr(0, end));
        if (end == text.npos) return parts;
        text.remove_prefix(end + 1);
    }
}

void declare_ports(std::set<std::string>& seen, const Names& ports) {
    for (const auto& port : ports) {
        if (port.size() > 32 ||
            port.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
                != std::string::npos || !seen.insert(port).second)
            fail("无效或重复的流端口: " + port);
    }
}

// A reversible edge has exactly one producer and one consumer. Branches
// partition bytes, so inversion never needs to guess which copy to retain.
std::vector<Step> compile_graph(std::string_view spec) {
    if (spec.size() > 8192) fail("计算图描述过长");
    std::vector<Step> pending;
    std::set<std::string> produced{"in"}, consumed{"out"};
    for (const auto& statement : fields(spec, '|')) {
        const auto parts = fields(statement, ':');
        if (parts.size() != 3 || pending.size() >= 64) fail("计算图节点格式或数量错误");
        Step step;
        step.inputs = fields(parts[0], '+');
        step.outputs = fields(parts[2], '+');
        declare_ports(consumed, step.inputs);
        declare_ports(produced, step.outputs);
        step.op = parts[1];
        step.scalar = step.op=="u32" || step.op=="bytes" || step.op=="delta32" ||
                      step.op=="zigzag" || step.op=="pack32";
        step.split = openstruct::node(step.op) || container::node(step.op) || step.op=="split" || step.op=="numbers" || step.op=="csv" ||
                     step.op=="tsv" || step.op=="ssv";
        if (openstruct::node(step.op) && !openstruct::arity(step.op,step.outputs.size())) fail("open structure: invalid arity");
        if (container::node(step.op) && step.outputs.size()!=2) fail("容器需要两个输出");
        if (step.op=="numbers" && step.outputs.size()!=2) fail("数字分流需要骨架和数值两个输出");
        step.join = parts[1] == "join";
        if (step.inputs.size() > 24 || step.outputs.size() > 24 ||
            (step.inputs.size() > 1) != step.join || (step.outputs.size() > 1) != step.split)
            fail("分流或合流端口数量错误");
        if (!step.split && !step.join && !step.scalar) {
            step.chain = parse_chain(parts[1]);
            if (step.chain.size() > 16) fail("分支流水线过长");
            for (const auto& node : step.chain)
                if (node.codec == "dag.v1") fail("不允许嵌套计算图");
            validate_chain(step.chain);
        }
        pending.push_back(std::move(step));
    }
    if (produced != consumed) fail("计算图存在未连接的端口");
    std::vector<Step> ordered;
    std::set<std::string> ready{"in"};
    while (!pending.empty()) {
        const auto next = std::find_if(pending.begin(), pending.end(), [&](const Step& step) {
            return std::all_of(step.inputs.begin(), step.inputs.end(),
                               [&](const auto& port) { return ready.contains(port); });
        });
        if (next == pending.end()) fail("计算图存在环");
        ready.insert(next->outputs.begin(), next->outputs.end());
        ordered.push_back(std::move(*next));
        pending.erase(next);
    }
    using typed::Type;
    std::map<std::string, Type> types{{"in",Type::Bytes}};
    for (const auto& s : ordered) {
        const Type input = s.op=="delta32" || s.op=="pack32" || s.op=="bytes" ? Type::U32 :
                           s.op=="zigzag" ? Type::Residual : Type::Bytes;
        for (const auto& p : s.inputs)
            if (types.at(p)!=input) fail("计算图流类型不匹配: "+p+" -> "+s.op);
        for (const auto& p : s.outputs) types[p]=Type::Bytes;
        if (s.op=="u32" || s.op=="zigzag") types[s.outputs[0]]=Type::U32;
        if (s.op=="delta32") types[s.outputs[0]]=Type::Residual;
        if (s.op=="numbers") types[s.outputs[1]]=Type::U32;
    }
    if (types.at("out")!=Type::Bytes) fail("计算图出口必须是字节流");
    return ordered;
}

using Streams = std::map<std::string, Bytes>;
Bytes take(Streams& streams, const std::string& name) {
    auto item = streams.extract(name);
    if (item.empty()) fail("缺少计算图输入流");
    return std::move(item.mapped());
}

uint8_t separator(const Step& step) {
    return step.op=="csv" ? ',' : step.op=="tsv" ? '\t' : ';';
}

class DagCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "dag.v1";
        d.kind = CodecKind::Container;
        d.name = "多流计算图";
        d.description = "按列或数字分流、整数差分与位打包、类型检查及逆拓扑解码";
        d.params.push_back({"spec", "string", "", "Base64 图描述", "", "", ""});
        return d;
    }

    static std::vector<Step> plan(const CodecParams& params) {
        const auto raw = base64_decode(params.get("spec", ""));
        return compile_graph(std::string(raw.begin(), raw.end()));
    }

    EncodeResult encode(ByteView input, const CodecParams& params) override {
        return execute(input,params,{},{});
    }
    static EncodeResult execute(ByteView input,const CodecParams& params,
                                std::string_view root,std::vector<Bytes> lanes) {
        Streams streams;
        if (lanes.empty()) streams["in"].assign(input.begin(), input.end());
        Bytes metadata;
        for (const auto& step : plan(params)) {
            if (!lanes.empty()) {
                if (!step.split || step.op!=root || step.inputs.size()!=1 ||
                    step.inputs.front()!="in" || step.outputs.size()!=lanes.size())
                    fail("prepared DAG root mismatch");
                for (size_t j=0;j<lanes.size();++j) streams[step.outputs[j]]=std::move(lanes[j]);
                lanes.clear();
                continue;
            }
            if (step.scalar) {
                streams[step.outputs[0]]=typed::transform(step.op,take(streams,step.inputs[0]),false);
            } else if (openstruct::node(step.op)) {
                auto ports=openstruct::split(step.op,take(streams,step.inputs[0]),step.outputs.size());
                for(size_t j=0;j<ports.size();++j)streams[step.outputs[j]]=std::move(ports[j]);
            } else if (container::node(step.op)) {
                container::split(step.op,take(streams,step.inputs[0]),streams[step.outputs[0]],streams[step.outputs[1]]);
            } else if (step.op=="numbers") {
                auto data=take(streams,step.inputs[0]);
                if (data.size()>typed::limit) fail("数字输入过大");
                typed::numbers(data,streams[step.outputs[0]],streams[step.outputs[1]]);
            } else if (step.split && step.op!="split") {
                auto data=take(streams,step.inputs[0]);
                if (data.size()>typed::limit) fail("表格输入过大");
                std::vector<Bytes> lanes(step.outputs.size());
                typed::columns(data,lanes,separator(step));
                for (size_t j=0;j<lanes.size();++j) streams[step.outputs[j]]=std::move(lanes[j]);
            } else if (step.split) {
                auto data = take(streams, step.inputs.front());
                const auto width = step.outputs.size();
                for (std::size_t i = 0; i < width; ++i) {
                    auto& lane = streams[step.outputs[i]];
                    lane.reserve((data.size() + width - 1) / width);
                    for (auto j = i; j < data.size(); j += width) lane.push_back(data[j]);
                }
            } else if (step.join) {
                auto& result = streams[step.outputs.front()];
                for (const auto& name : step.inputs) {
                    auto data = take(streams, name);
                    put_u64(metadata, data.size());
                    result.insert(result.end(), data.begin(), data.end());
                }
            } else {
                auto encoded = encode_chain(step.chain, take(streams, step.inputs.front()));
                put_bytes32(metadata, serialize_metadata(encoded.node_metadata));
                streams.emplace(step.outputs.front(), std::move(encoded.data));
            }
        }
        return {take(streams, "out"), std::move(metadata)};
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams& params) override {
        const auto steps = plan(params);
        Reader reader(metadata);
        std::vector<ByteView> records;
        for (const auto& step : steps) {
            if (step.split || step.scalar) records.emplace_back();
            else if (step.join) records.push_back(reader.bytes(8 * step.inputs.size()));
            else records.push_back(reader.bytes(reader.u32()));
        }
        reader.expect_end();
        Streams streams;
        streams["out"].assign(input.begin(), input.end());
        for (auto i = steps.size(); i-- > 0;) {
            const auto& step = steps[i];
            if (step.join) {
                auto data = take(streams, step.outputs.front());
                Reader lengths(records[i]), payload(data);
                for (const auto& name : step.inputs) {
                    const auto length = lengths.u64();
                    if (length > payload.remaining()) fail("合流长度越界");
                    auto lane = payload.bytes(length);
                    streams[name].assign(lane.begin(), lane.end());
                }
                payload.expect_end();
            } else if (step.scalar) {
                streams[step.inputs[0]]=typed::transform(step.op,take(streams,step.outputs[0]),true);
            } else if (openstruct::node(step.op)) {
                std::vector<Bytes> ports;
                for(const auto& name:step.outputs)ports.push_back(take(streams,name));
                streams[step.inputs[0]]=openstruct::restore(step.op,ports);
            } else if (container::node(step.op)) {
                streams[step.inputs[0]]=container::restore(step.op,take(streams,step.outputs[0]),take(streams,step.outputs[1]));
            } else if (step.op=="numbers") {
                streams[step.inputs[0]]=typed::decimals(take(streams,step.outputs[0]),take(streams,step.outputs[1]));
            } else if (step.split && step.op!="split") {
                std::vector<Bytes> lanes;
                for (const auto& name:step.outputs) lanes.push_back(take(streams,name));
                streams[step.inputs[0]]=typed::rows(lanes,separator(step));
            } else if (step.split) {
                const auto width = step.outputs.size();
                std::size_t size = 0;
                for (const auto& name : step.outputs) size += streams.at(name).size();
                auto& result = streams[step.inputs.front()];
                result.resize(size);
                for (std::size_t j = 0; j < width; ++j) {
                    auto lane = take(streams, step.outputs[j]);
                    if (lane.size() != size / width + (j < size % width)) fail("分流长度异常");
                    for (std::size_t k = 0; k < lane.size(); ++k) result[k * width + j] = lane[k];
                }
            } else {
                const auto values = deserialize_metadata(records[i], step.chain.size());
                streams[step.inputs.front()] = decode_chain(step.chain,
                    take(streams, step.outputs.front()), values);
            }
        }
        return {take(streams, "in")};
    }
};
} // namespace

ChainEncodeResult encode_split_dag(const GraphChain& chain,std::string_view op,std::vector<Bytes> lanes) {
    if (chain.size()!=1 || chain[0].codec!="dag.v1" || lanes.empty()) fail("invalid prepared graph");
    auto y=DagCodec::execute({},chain[0].params,op,std::move(lanes));
    ChainEncodeResult result;
    result.data=std::move(y.data);
    result.total_metadata_bytes=y.metadata.size();
    result.node_metadata.push_back(std::move(y.metadata));
    return result;
}

GraphChain graph_from_text(std::string_view text) {
    if (text.find(':') == text.npos) {
        auto chain = parse_chain(text);
        validate_chain(chain);
        return chain;
    }
    compile_graph(text);
    const auto bytes = ByteView(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
    return {GraphNode("dag.v1", CodecParams{{"spec", base64_encode(bytes)}})};
}

void register_dag_codec() {
    CodecRegistry::instance().add(std::make_unique<DagCodec>());
}
} // namespace ac
