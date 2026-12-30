// Bounded archive scheduler. No per-source IDs, file suffixes or learned labels.
void auto_archive_block(ByteView block,BlockCompressResult& out,const PlannerConfig& cfg,BlockCompressor::SolidMembers members){
    if(block.empty())return;
    using Clock=std::chrono::steady_clock;
    auto stats=cfg.stats;
    uint64_t best=block.size()+4+graph_entry_bytes(out.chain);
    const uint64_t store=best;
    std::string winner="store";
    auto attempt=[&](std::string name,const std::string& spec,bool transform,std::vector<Bytes> lanes={}){
        check_deadline(cfg.deadline);
        const auto start=Clock::now();
        bool valid=false;
        try{
            auto chain=graph_from_text(spec);
            validate_chain(chain);
            ChainEncodeResult y;
            // Verify a byte rewrite on its own boundary. The terminal is the
            // same validated codec used on raw input. Replaying a whole CM
            // stream to check four substitution rules doubles the slow work.
            if(chain.size()==2 && chain.front().codec=="pairfold.v1" && lanes.empty()){
                GraphChain prefix{chain.front()};
                auto tokens=encode_chain(prefix,block);
                auto restored=decode_chain(prefix,tokens.data,tokens.node_metadata);
                if(restored.size()!=block.size() || !std::equal(restored.begin(),restored.end(),block.begin()))
                    fail("pairfold: inverse check failed");
                y=encode_chain(GraphChain{chain.back()},tokens.data);
                y.total_metadata_bytes+=tokens.total_metadata_bytes;
                y.node_metadata.insert(y.node_metadata.begin(),std::move(tokens.node_metadata.front()));
                transform=false;
            }else y=lanes.empty()?encode_chain(chain,block):encode_split_dag(chain,name,std::move(lanes));
            const auto cost=payload_size(y)+graph_entry_bytes(chain);
            valid=true;
            if(cost<best && transform){
                auto inv=decode_chain(chain,y.data,y.node_metadata);
                valid=inv.size()==block.size() && std::equal(inv.begin(),inv.end(),block.begin());
            }
            if(valid && cost<best){
                best=cost;winner=name;
                out.chain=std::move(chain);
                out.payload=std::move(y.data);
                out.metadata=std::move(y.node_metadata);
            }
        }catch(const Error&){valid=false;} // unsupported structure, retain incumbent
        if(stats){
            ++stats->mature_trials;
            std::lock_guard<std::mutex> lock(stats->trace_lock);
            auto& c=stats->component_costs[name];
            ++c[0];c[1]+=valid;
            c[5]+=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();
        }
        check_deadline(cfg.deadline);
    };
    const auto n=block.size();
    std::string_view s(reinterpret_cast<const char*>(block.data()),n);
    auto prefix=s.substr(0,65536);
    auto count=[&](char c){return std::count(prefix.begin(),prefix.end(),c);};
    size_t text=0,zero=0,sampled=0;
    std::array<unsigned,256> histogram{};
    const auto w=std::min<size_t>(n,4096);
    for(auto pos:{size_t(0),(n-w)/2,n-w}){
        for(unsigned char c:s.substr(pos,w)){
            ++histogram[c];++sampled;zero+=!c;
            text+=(c>=32 && c<127)||c==9||c==10||c==13;
        }
    }
    double h=0;
    for(auto x:histogram)if(x){double p=double(x)/sampled;h-=p*std::log2(p);}
    const bool textual=text*10>sampled*9;
    const bool dense=h>7.85 && zero*64<sampled;
    const bool tensor=n>=12 && s[8]=='{' && prefix.find("\"data_offsets\"")!=s.npos;
    const bool mobile=n>=8 && s.substr(4,4)=="TFL3";
    // Choose the primary terminal once. Expensive CM is reserved for compressible
    // streams. The tensor header is a hint, not authorization to skip validation.
    const std::string z="zstd.v1(level=19)";
    const std::string cm="cm.v1";
    const std::string lz="lzma2.xz.v1(level=6,extreme=0)";
    // A safetensors header describes the entire file, not necessarily this block.
    // Detect stationary byte planes on every block, including unlabelled tails.
    const std::string fast="zstd.v1(level=3)";
    bool planes=false;
    int low_entropy=-1;
    // High entropy mantissas are better stored than entropy-coded. Estimate
    // both possible phases independently, without assuming a tensor header.
    if(!mobile && !textual && n>=(1u<<20)){
        int phase=-1;
        for(unsigned i:{1u,3u}){
            auto x=block.subspan(((n-65536)*i/4)&~size_t(1),65536);
            unsigned counts[2][256]{};
            for(size_t j=0;j<x.size();++j)++counts[j&1][x[j]];
            double ent[2]{};
            for(int k=0;k<2;++k)for(auto v:counts[k])if(v){
                double p=double(v)/32768;
                ent[k]-=p*std::log2(p);
            }
            int k=ent[0]<ent[1]?0:1;
            if(ent[1-k]<7.94 || ent[k]>6.8 || (phase>=0 && phase!=k)){phase=-1;break;}
            phase=k;
        }
        low_entropy=phase;
    }
    if(low_entropy<0 && n>=524288 && !textual && !mobile){
        unsigned votes=0;
        for(size_t i:{1u,3u}){
            auto x=block.subspan(((n-65536)*i/4)&~size_t(7),65536);
            auto mode=numplanes::discover(x);
            if(mode && numplanes::supported_by_probes(x,mode))++votes;
        }
        planes=votes==2;
    }
    const bool whole_tensor=tensor && n<(32u<<20);
    const bool bundled=memberports::promising(block,members);
    const auto container_id=memberports::identify(block);
    periodic::Model periodic_layout;
    if (!textual && !whole_tensor && !mobile && !bundled && !container_id && !planes &&
        low_entropy<0 && n>=(256u<<10) && n<=periodic::cap)
        periodic_layout=periodic::discover(block.first(std::min(n,periodic::tile)));
    // Small, independent fit and validation regions. "direct" is the price
    // of the best sampled terminal. A transform has to beat it twice.
    std::string records,structured_label;
    bool skip_direct=false;
    const std::string mid="zstd.v1(level=9)";
    std::string direct=cm;
    uint64_t direct_projection=0;
    auto label=[&](const std::string& codec){
        return codec==cm?"cm":codec==lz?"lzma6":codec==mid?"zstd9":"zstd3";
    };
    auto trace_probe=[&](const std::string& name,bool ok,Clock::time_point t){
        if (!stats) return;
        std::lock_guard<std::mutex> lock(stats->trace_lock);
        auto& a=stats->component_costs[name];
        ++a[0];a[1]+=ok;
        a[5]+=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-t).count();
    };
    if(whole_tensor || n<256 || planes || low_entropy>=0)direct=fast;
    else if(mobile)direct=lz;
    else if(n>=65536){
        const auto start=Clock::now();
        const auto width=std::min<size_t>(n>=(1u<<20)?32768:16384,n/12);
        Bytes sample;sample.reserve(width*4);
        for(size_t i:{1u,3u,5u,7u}){
            auto x=block.subspan((n-width)*i/8,width);
            sample.insert(sample.end(),x.begin(),x.end());
        }
        auto price=[&](const std::string& spec,ByteView x){
            check_deadline(cfg.deadline);
            return payload_size(encode_chain(parse_chain(spec),x));
        };
        const auto plain=price(fast,sample);
        // Incompressible media and packed weights should never pay for a
        // whole CM trial just because the block is shorter than one MiB.
        bool cheap=dense && plain*1000>=sample.size()*999;
        // An incompressible prefix alone is insufficient for containers:
        // include the central directory / trailer in the fallback decision.
        if(cheap && (container_id || bundled)){
            auto tail=block.last(width);
            if(price(fast,tail)*100<tail.size()*95)cheap=false;
        }
        direct=fast;
        auto incumbent=plain;
        if(!cheap){
            auto m=price(mid,sample);
            auto l=price(lz,sample);
            auto c=price(cm,sample);
            // Prefer a cheaper inverse on near ties only. The threshold is
            // relative to the best measured byte count, never input length.
            auto minimum=std::min({m,l,c,plain});
            const auto slack=std::max<uint64_t>(4,minimum/400);
            if(plain<=minimum+slack){direct=fast;incumbent=plain;}
            else if(m<=minimum+slack){direct=mid;incumbent=m;}
            else if(l<=minimum+slack){direct=lz;incumbent=l;}
            else{direct=cm;incumbent=c;}
        }
        direct_projection=incumbent*n/sample.size();
        trace_probe("terminal_probe",true,start);
        if(!cheap && !bundled && !periodic_layout.period){
            auto trial=[&](const std::string& op,const std::string& tag){
                const auto started=Clock::now();
                bool applicable=false;
                try{
                    // A sketch is disposable. Cache its transformed stream and
                    // price each backend on exactly the same bytes.
                    auto y=encode_chain(parse_chain(op),sample);
                    const auto side=payload_size(y)-y.data.size();
                    const bool pairs=op=="pairfold.v1";
                    // Short samples underprice long CM contexts. A deeply
                    // shortened byte stream can justify one close challenger
                    // on small blocks; compare actual complete wire costs.
                    const bool close=pairs && n<=(1u<<20) && y.data.size()*10<sample.size()*9;
                    uint64_t best_alt=close?incumbent+incumbent/25:incumbent;
                    std::string terminal;
                    if(pairs && y.data.size()*100>sample.size()*97)fail("weak pair evidence");
                    for(const auto& t:{fast,mid,lz,cm}){
                        if(pairs ? t!=direct : t==fast)continue;
                        // The row model was priced against its long-window
                        // terminals in Stage12; short-window mid mispicks it.
                        if(tag=="records" && t!=lz && t!=cm)continue;
                        auto cost=price(t,y.data)+side;
                        if(cost<best_alt){best_alt=cost;terminal=t;}
                    }
                    applicable=true;
                    if(!terminal.empty() && (close || best_alt*1000<incumbent*(pairs?998:990))){
                        const auto candidate=op+"->"+terminal;
                        // Between slice 3/8 and 5/8. Never reuse training bytes.
                        const auto len=std::min<size_t>(n/16,98304);
                        const auto hold=block.subspan((n-len)/2,len);
                        auto raw=price(direct,hold);
                        auto alt=price(candidate,hold);
                        if(alt<raw || (close && alt*100<raw*106)){
                            records=candidate;
                            structured_label=tag+"_"+(terminal==lz?"lzma":label(terminal));
                            skip_direct=alt*10<raw*9 && best_alt*10<incumbent*9;
                        }
                    }
                }catch(const Error&){/* An invalid transform cannot displace the baseline. */}
                check_deadline(cfg.deadline);
                trace_probe(tag+"_probe",applicable,started);
            };
            const auto lines=std::count(sample.begin(),sample.end(),'\n');
            const bool source=textual && (count(';')>=8 || count('(')>=12 || count('_')>=16);
            // Prefer low-overhead local folding for ordinary source, but
            // reserve the row model for data with repeated numeric fields.
            const auto digits=std::count_if(sample.begin(),sample.end(),[](uint8_t x){return x>='0' && x<='9';});
            const bool local=source && digits<lines*3 && !container_id;
            if(local)trial("pairfold.v1","pairs");
            if(textual && lines>=32 && (records.empty() || structured_label.starts_with("pairs_")))
                trial("recordcols.v1","records");
            else if(!textual && !container_id && !tensor){
                size_t branches=0;
                for(size_t j=0;j+4<sample.size();++j)
                    branches+=(sample[j]==0xe8 || sample[j]==0xe9) && (sample[j+4]==0 || sample[j+4]==255);
                if(branches*512>sample.size())trial("bcj.v2","branches");
            }
            if(!local && records.empty() && (source || (!textual && !container_id && zero*8>sampled)))
                trial("pairfold.v1","pairs");
        }
    }else if (dense && n>=2048 && !container_id) {
        const auto fast_price=payload_size(encode_chain(parse_chain(fast),block.first(std::min<size_t>(n,4096))));
        if(fast_price>=std::min<size_t>(n,4096))direct=fast;
    }
    if(skip_direct)attempt("zstd3",fast,false);
    else attempt(label(direct),direct,false);
    // Sampling may reject CM for a block whose short windows look dense while
    // the full byte stream still has long-range structure. Keep the fast path
    // for the probe, but let the actual block compete against CM once. The
    // full cost guard still decides: no size regression is accepted just for
    // the speed of skipping the strongest terminal.
    if(n<=(16u<<20) && (direct==fast || direct==mid || (direct==lz && n<=(2u<<20))))
        attempt("cm_fallback",cm,false);
    const auto floor=best;
    // Materialize only the split, price bounded head/tail samples per lane,
    // then compete as one reversible graph (including the split/join overhead).
    auto ports=[&](std::string op,unsigned arity){
        const auto start=Clock::now();
        const bool sqlite=op=="sqlpage1";
        const bool image=op=="apngseq1" || op=="jpegscan1";
        std::string spec="in:"+op+":",body,join;
        bool ok=false;
        const bool field=op=="binrecords1" || op=="recordports1" || op=="wordlex1" || op=="xmlports1";
        uint64_t projection=0;
        std::vector<Bytes> lanes;
        try{
            if(op=="memberports1")lanes=memberports::split(block,members);
            else if(op=="periodic1")lanes=periodic::split(block,periodic_layout);
            else {
                auto parts=dynamic::apply({op,arity},block);
                for(auto& lane:parts.ports)lanes.emplace_back(std::move(lane.bytes));
            }
            if(lanes.size()!=arity)fail("invalid prepared lane count");
            for(unsigned i=0;i<arity;++i){
                check_deadline(cfg.deadline);
                const auto& bytes=lanes[i];
                auto id=std::to_string(i);
                spec+=(i?"+a":"a")+id;
                join+=(i?"+b":"b")+id;
                std::string terminal="store.v1";
                if(bytes.size()>=64){
                    size_t w=std::min<size_t>(8192,bytes.size()/2);
                    Bytes sample(bytes.begin(),bytes.begin()+w);
                    sample.insert(sample.end(),bytes.end()-w,bytes.end());
                    uint64_t price=sample.size();
                    auto price_lane=[&](const std::string& codec){
                        auto v=encode_chain(parse_chain(codec),sample);
                        auto cost=payload_size(v);
                        if(cost<price){terminal=codec;price=cost;}
                    };
                    price_lane(fast);
                    const bool media=container::node(op) || op=="memberports1";
                    const bool packed=(op=="memberports1" && i==2) || (media && op!="memberports1" && i==1);
                    // Cheap filters are evaluated independently of the selected backend.
                    if(sqlite || image || (!packed && (field || media || op=="csv" || op=="tsv" || op=="ssv"))){
                        if(bytes.size()>=4096)price_lane(lz);
                        if(bytes.size()<=(4u<<20) || sqlite || image)price_lane(cm);
                    }
                    if(sqlite || image)price_lane(z);
                    else if(terminal==fast && bytes.size()>32768 && op!="periodic1")
                        price_lane(op=="tensorports1" ? z : mid);
                    // Extra graph steps are eligible only when both ends of
                    // the residual support the lag. Keep the selected terminal.
                    if(field && bytes.size()>=8192 && terminal!="store.v1"){
                        const auto original=terminal;
                        auto transformed="stride.v1(lag=1)->"+original;
                        const auto alt=payload_size(encode_chain(parse_chain(transformed),sample));
                        if(alt+32<price && alt*100<price*96){
                            auto wins=[&](ByteView x){
                                return payload_size(encode_chain(parse_chain(transformed),x))<
                                    payload_size(encode_chain(parse_chain(original),x));
                            };
                            if(wins(ByteView(sample).first(w)) && wins(ByteView(sample).last(w))){
                                terminal=transformed;price=alt;
                            }
                        }
                    }
                    projection+=price*bytes.size()/sample.size();
                }else projection+=bytes.size();
                body+="|a"+id+":"+terminal+":b"+id;
            }
            ok=true;
        }catch(const Error&){}
        check_deadline(cfg.deadline);
        if(stats){
            std::lock_guard<std::mutex> lock(stats->trace_lock);
            auto& c=stats->component_costs[op+"_probe"];
            ++c[0];c[1]+=ok;
            c[5]+=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();
        }
        // Head/tail extrapolation is deliberately conservative: a large
        // margin against BOTH the direct pilot and the encoded incumbent
        // is needed to prune. Never apply this to structured containers.
        if(ok && field && direct_projection && projection>direct_projection*5/4+256 &&
           projection>best*4/3+256){
            trace_probe(op+"_pruned",true,Clock::now());return;
        }
        if(ok)attempt(op,spec+body+"|"+join+":join:out",true,std::move(lanes));
    };
    // Distinguish high-entropy independent mantissas from correlated
    // images: the same two-lane signature can describe both. Allow the
    // strongest sampled representation to challenge fast planes.
    std::string challenger;
    if(!whole_tensor && (planes || low_entropy>=0) && n<=(16u<<20)){
        const auto start=Clock::now();
        auto x=block.subspan(((n-131072)/2)&~size_t(7),131072);
        uint64_t price=x.size();
        for(const auto& spec:{cm,"numplanes.v1->"+cm,"numplanes.v1->"+lz}){
            auto enc=encode_chain(parse_chain(spec),x);
            auto cost=payload_size(enc);
            if(cost<price){price=cost;challenger=spec;}
        }
        if(stats){
            std::lock_guard<std::mutex> lock(stats->trace_lock);
            auto& c=stats->component_costs["plane_backend_probe"];
            ++c[0];++c[1];
            c[5]+=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();
        }
    }
    if(bundled)ports("memberports1",4);
    if(periodic_layout.period)ports("periodic1",3);
    if(!records.empty()){
        attempt(structured_label,records,true);
        if(skip_direct && best==floor && direct!=fast)attempt(label(direct),direct,false);
    }
    if(whole_tensor){
        ports("tensorports1",6);
    }else if(low_entropy>=0){
        auto a=low_entropy==0?fast:"store.v1";
        auto b=low_entropy==1?fast:"store.v1";
        attempt("plane_pair","in:split:a+b|a:"+a+":c|b:"+b+":d|c+d:join:out",true);
    }else if(planes){
        attempt("numplanes_fast","numplanes.v1(probe=1)->"+fast,true);
    }else if(mobile){
        ports("tflqports1",4);
    }else if(n>=512 && n<=sqlpages::cap && s.substr(0,15)=="SQLite format 3" && s[15]=='\0'){
        ports("sqlpage1",6);
    }else if(!bundled && n>=512 && n<=(32u<<20)){
        if(s.starts_with("PK\003\004")){
            ports("zipdir1",2);
            ports("office",2);
        }
        else if(container_id>=6 && container_id<=9){
            ports(std::string(memberports::operations[container_id]),2);
            // Stage13's media container branch used to hide the older
            // byte-plane candidate. Let it still compete on full cost.
            if(n<=(16u<<20) && zero*16>sampled)
                attempt("numplanes","numplanes.v1(probe=1)->"+z,true);
        }
        else if(s.starts_with("RIFF") && s.substr(8,4)=="WAVE")ports("pcmres1",3);
        else if(s.starts_with("RIFF") && s.substr(8,4)=="WEBP")ports("webpriff1",2);
        else if(s.starts_with("%PDF-"))ports("pdf",2);
        else if(s.starts_with("\211PNG\r\n\032\n")){
            ports("apngseq1",2);
            ports("png",2);
        }
        else if(static_cast<unsigned char>(s[0])==0xff && static_cast<unsigned char>(s[1])==0xd8)ports("jpegscan1",2);
        else if(!dense && n<=(16u<<20)){
            if(!textual && !periodic_layout.period && n>=8192 && recordview::detect(block).period)
                ports("binrecords1",5);
            if(textual && !structured_label.starts_with("pairs_") && count('\n')>=16 &&
               (count(';')>=8 || count('(')>=12 || count('_')>=16)){
                // Lexical lanes and row templates model different evidence.
                // Both can challenge a plain terminal; the graph pays every byte.
                if(structured_label.starts_with("records_"))ports("recordports1",4);
                else if(n>=(32u<<10) && n<=(4u<<20))ports("wordlex1",5);
            }
            auto start=prefix.find_first_not_of(" \t\r\n");
            const char first=start==prefix.npos?0:prefix[start];
            unsigned columns=0;
            char delimiter=0;
            if(textual && count('\n')>=8 && first!='{' && first!='[' && first!='<'){
                for(char sep:{',','\t',';'}){
                    bool quoted=false;
                    unsigned fields=1,expected=0,rows=0;
                    for(unsigned char c:prefix){
                        if(!typed::field_end(c,quoted,sep))continue;
                        if(c!='\n'){++fields;continue;}
                        if(rows && expected!=fields)break;
                        expected=fields;fields=1;
                        if(++rows==8)break;
                    }
                    if(rows==8 && expected>=2 && expected<=8){
                        columns=expected;delimiter=sep;break;
                    }
                }
            }
            if(columns)ports(delimiter==','?"csv":delimiter=='\t'?"tsv":"ssv",columns);
            else if(first=='<' && count('<')>=12 && count('>')>=12 && count('=')>=8){
                if(prefix.find("<html")!=s.npos)
                    attempt("htmlinline","htmlinline.v1->"+cm,true);
                else {
                    attempt("xmlslots","xmlslots.v1->"+cm,true);
                    if(n>=(64u<<10))ports("xmlports1",4);
                }
            }else if(first=='[' && count('{')>=4 && count(':')>=8){
                attempt("jsonarray_recordcols","jsonarray.v1->recordcols.v1->"+cm,true);
                attempt("recordcols","recordcols.v1->"+cm,true);
            }else if(first=='{' && count('\n')>=8 && count('{')>=8 && count(':')>=8 && count('"')>=16)
                attempt("jsonlshape","jsonlshape.v1->"+cm,true);
            else if(textual && count('\n')>=16 && count(':')>=16 && count(' ')>=32 && count(';')<8)
                attempt("logshape","logshape.v1->"+cm,true);
            else if(!textual && zero*16>sampled && n>=65536)
                attempt("numplanes","numplanes.v1(probe=1)->"+z,true);
        }
    }
    if(!challenger.empty()){
        if(challenger==cm)attempt("cm_challenge",cm,false);
        else attempt(challenger.ends_with(cm)?"numplanes_cm":"numplanes_lzma",challenger,true);
    }
    if(stats){
        std::lock_guard<std::mutex> lock(stats->trace_lock);
        auto& c=stats->component_costs[winner];
        ++c[2];c[3]+=n;c[4]+=(best<floor?floor:store)-best;
        if(best<floor)++stats->mature_wins;
    }
}
