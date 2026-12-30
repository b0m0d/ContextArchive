#include "../src/object_archive.hpp"
#include "ac/registry.hpp"
#include <iostream>

namespace oa=ac::object_archive;
using namespace ac;
int main(int argc,char** argv) {
    if(argc!=2){std::cerr<<"usage: object_archive_unit output-directory\n";return 2;}
    try{
        register_builtin_codecs();
        const auto root=path_from_utf8(argv[1]);fs::create_directories(root);
        const auto stage=root/"payload.bin", archive=root/"object.acp";
        oa::Plan p;p.graphs.push_back({GraphNode{"store.v1"}});
        Bytes payload;
        auto append_literal=[&](ByteView raw){
            auto encoded=encode_chain(p.graphs[0],raw);
            oa::Object o;o.raw_size=raw.size();o.crc=crc32c(raw);o.graph=0;
            o.payload_offset=payload.size();o.payload_size=encoded.data.size();o.metadata=std::move(encoded.node_metadata);
            payload.insert(payload.end(),encoded.data.begin(),encoded.data.end());p.objects.push_back(std::move(o));
        };
        const Bytes a={'A','B','C','D','E','F'};
        append_literal(a);
        // Alias concatenation of two disjoint slices, with its own CRC.
        const Bytes b={'B','C','E','F'};
        oa::Object concat;concat.kind=oa::ObjectKind::Concat;concat.raw_size=b.size();concat.crc=crc32c(b);
        concat.payload_offset=payload.size();concat.dependencies={{0,1,2},{0,4,2}};p.objects.push_back(concat);
        // Patch object uses normal graph encoding for patch payload.
        const Bytes c={'B','X','E','F','G'};
        auto patch=make_patch(b,c);auto encoded=encode_chain(p.graphs[0],patch);
        oa::Object delta;delta.kind=oa::ObjectKind::Patch;delta.raw_size=c.size();delta.crc=crc32c(c);delta.graph=0;
        delta.payload_offset=payload.size();delta.payload_size=encoded.data.size();delta.metadata=std::move(encoded.node_metadata);
        delta.dependencies={{1,0,b.size()}};
        payload.insert(payload.end(),encoded.data.begin(),encoded.data.end());p.objects.push_back(delta);
        oa::File dir;dir.path="tree";dir.directory=true;p.files.push_back(dir);
        oa::File f;f.path="tree/a.bin";f.size=a.size();f.crc=crc32c(a);f.slices={{0,0,a.size()}};p.files.push_back(f);
        oa::File g;g.path="tree/b.bin";g.size=b.size();g.crc=crc32c(b);g.slices={{1,0,b.size()}};p.files.push_back(g);
        oa::File h;h.path="tree/c.bin";h.size=c.size();h.crc=crc32c(c);h.slices={{2,0,c.size()}};p.files.push_back(h);
        oa::File empty;empty.path="tree/empty";p.files.push_back(empty);
        // File order differs from object order; both earlier and later
        // objects have multiple consumers and must be scattered correctly.
        Bytes mixed=c;mixed.insert(mixed.end(),a.begin(),a.end());
        oa::File mix;mix.path="tree/mix.bin";mix.size=mixed.size();mix.crc=crc32c(mixed);
        mix.slices={{2,0,c.size()},{0,0,a.size()}};p.files.push_back(mix);
        const auto rejected=[&](auto mutate){
            auto bad=p;mutate(bad);
            try{oa::validate(bad,payload.size());throw std::runtime_error("malformed plan accepted");}
            catch(const ac::Error&){}
        };
        rejected([](auto& bad){bad.objects[1].dependencies[0].object=1;});
        rejected([](auto& bad){bad.objects[1].dependencies[0].offset=UINT64_MAX;});
        rejected([](auto& bad){bad.objects[1].dependencies[0].length=UINT64_MAX;});
        rejected([](auto& bad){bad.objects[2].payload_offset=0;});
        rejected([](auto& bad){bad.files[1].path="../escape";});
        rejected([](auto& bad){bad.files[2].path=bad.files[1].path;});
        rejected([](auto& bad){bad.files[2].path=bad.files[1].path+"/nested";});
        {
            std::ofstream out(stage,std::ios::binary|std::ios::trunc);oa::write_bytes(out,payload);
        }
        oa::write(archive,stage,p,true);
        if(fs::file_size(archive)!=oa::archive_bytes(p,payload.size()))fail("exact cost mismatch");
        // Incremental writer mixes extents from a previously verified archive
        // with newly staged payload, but does not create a full second staging
        // payload. Expected CRCs bind those exact compressed bytes.
        auto whole_file=[](const fs::path& path){
            std::ifstream in(path,std::ios::binary);return oa::read_bytes(in,fs::file_size(path));
        };
        const auto original_wire=whole_file(archive);
        const auto incremental=root/"incremental.acp";
        std::vector<oa::PayloadExtent> extents;
        extents.push_back({archive,oa::kHeaderBytes,p.objects[0].payload_size,
                           crc32c(ByteView(payload).first(p.objects[0].payload_size))});
        extents.push_back({});
        const auto& po=p.objects[2];
        extents.push_back({stage,po.payload_offset,po.payload_size,
                           crc32c(ByteView(payload).subspan(po.payload_offset,po.payload_size))});
        oa::write_extents(incremental,extents,p,true);
        if(whole_file(incremental)!=original_wire)fail("incremental extent wire mismatch");
        auto reject_extent=[&](auto mutate){
            auto bad=extents;mutate(bad);
            try{oa::write_extents(incremental,bad,p,true);throw std::runtime_error("malformed extent accepted");}
            catch(const ac::Error&){}
            if(whole_file(incremental)!=original_wire)fail("failed extent replaced verified archive");
        };
        reject_extent([](auto& x){x[0].crc^=1;});
        reject_extent([](auto& x){x[0].offset=UINT64_MAX;});
        reject_extent([&](auto& x){x[0].source=stage;x[0].offset=0;x[2].source=stage;x[2].offset=0;});
        reject_extent([](auto& x){x[1].crc=1;});
        reject_extent([](auto& x){++x[2].length;});
        // Reusing the verified output itself is safe: publish happens only
        // after all source handles close and the new temporary CRC verifies.
        auto same=extents;
        same[0].source=incremental;same[2].source=incremental;same[2].offset=oa::kHeaderBytes+po.payload_offset;
        oa::write_extents(incremental,same,p,true);
        if(whole_file(incremental)!=original_wire)fail("same-output extent replacement mismatch");
        oa::Archive reader(archive);reader.verify();
        if(reader.read_entry(1)!=a||reader.read_entry(2)!=b||reader.read_entry(3)!=c||!reader.read_entry(4).empty())
            fail("roundtrip mismatch");
        reader.extract_all(root/"restored",true);
        std::ifstream restored(root/"restored"/"tree"/"c.bin",std::ios::binary);
        if(oa::read_bytes(restored,c.size())!=c)fail("extracted bytes mismatch");
        std::ifstream mixed_out(root/"restored"/"tree"/"mix.bin",std::ios::binary);
        if(oa::read_bytes(mixed_out,mixed.size())!=mixed)fail("out-of-order scattered file mismatch");
        const auto stats=reader.extraction_stats();
        if(stats.objects!=3||stats.decode_calls!=3||stats.redecode_calls!=0||
           stats.dispatched_slices!=5||stats.peak_open_files>32)
            fail("object-first dispatch did not preserve decode-once invariant");
        std::cout<<"object archive: exact cost, literal/concat/patch, file slice/CRC, extraction, malformed plans PASS\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}


