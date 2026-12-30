#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <functional>
#include <limits>
#include <utility>
namespace ac {
struct CourseDpTrace {
    const char* scope; std::size_t logical_id; std::uint64_t window_offset;
    std::size_t j, prev; double prefix_cost,segment_cost,total;
    bool selected,feasible;
};
using CourseDpSink=std::function<void(const CourseDpTrace&)>;
struct CourseUnit {
    std::array<double,6> features{}; std::uint64_t bytes=0;
    bool hard_before=false;
};
struct CoursePartition {
    std::vector<std::size_t> ends,prev; std::vector<double> cost;
    std::size_t tested=0;
};
// Fixed, bounded feature scales; lag matches refer only to adjacent bytes within a
// contiguous sample, never across discontinuous head/middle/tail windows.
inline CourseUnit course_profile(const std::vector<ByteView>& pieces, std::uint64_t bytes) {
    CourseUnit u; u.bytes=bytes;
    std::array<std::size_t,256> hist{}; std::array<std::size_t,3> eq{},pairs{};
    std::size_t n=0, print=0;
    for(auto s:pieces) {
        for(std::size_t i=0;i<s.size();++i) {
            auto c=s[i]; ++hist[c]; ++n;
            if ((c>=32 && c<=126)||c==9||c==10||c==13) ++print;
            for(std::size_t k=0;k<3;++k) {std::size_t lag=1u<<k;
                if(i>=lag){++pairs[k]; eq[k]+=s[i-lag]==c;}}
        }
    }
    if(!n) return u;
    u.features[0]=double(hist[0])/n;u.features[1]=double(print)/n;
    for(std::size_t k=0;k<3;++k) u.features[k+2]=pairs[k]?double(eq[k])/pairs[k]:0;
    for(auto v:hist) if(v){double p=double(v)/n;u.features[5]-=p*std::log2(p)/8;}
    return u;
}
inline CourseUnit course_profile(ByteView s) {return course_profile(std::vector<ByteView>{s},s.size());}
// Weighted SSE plus a per-segment penalty. Bytes / 65536 defines a fixed unit
// of weight (not a sample-dependent normalization); all coordinates are in [0,1].
inline CoursePartition course_partition(const std::vector<CourseUnit>& u, std::size_t span,
        std::uint64_t cap, double penalty, const CourseDpSink& sink={},
        const char* scope="region",std::size_t logical_id=0,std::uint64_t window_offset=0) {
    if(!span || span>4096 || !cap || !std::isfinite(penalty) || penalty<0) fail("invalid course DP budget/penalty");
    const auto n=u.size(); const auto inf=std::numeric_limits<double>::infinity();
    CoursePartition r; r.prev.assign(n+1,0); r.cost.assign(n+1,inf);r.cost[0]=0;
    std::vector<std::uint64_t> off(n+1);
    std::vector<std::array<double,6>> p(n+1); std::vector<double> q(n+1);
    std::vector<std::size_t> ns(n+1), barrier(n+1);
    for(std::size_t k=0;k<n;++k){
        if(!u[k].bytes || u[k].bytes>cap || UINT64_MAX-off[k]<u[k].bytes) fail("invalid course DP unit size");
        off[k+1]=off[k]+u[k].bytes;const double w=u[k].bytes/65536.0;
        p[k+1]=p[k];q[k+1]=q[k];
        for(std::size_t d=0;d<6;++d){const double x=u[k].features[d]; if(!std::isfinite(x)||x<0||x>1.0000001) fail("invalid course DP feature");
            p[k+1][d]+=w*x;q[k+1]+=w*x*x;}
        barrier[k+1]=u[k].hard_before?k:barrier[k];
    }
    for(std::size_t j=1;j<=n;++j){
        double bestseg=0;
        auto lo=std::max(j>span?j-span:0,barrier[j]);
        for(std::size_t i=j;i-- >lo;){
            if(off[j]-off[i]>cap)break;
            double proj=0;for(std::size_t d=0;d<6;++d){auto v=p[j][d]-p[i][d];proj+=v*v;}
            const auto seg=std::max(0.,q[j]-q[i]-proj/((off[j]-off[i])/65536.0))+penalty;
            const double v=r.cost[i]+seg; ++r.tested;
            if(sink)sink({scope,logical_id,window_offset,j,i,r.cost[i],seg,v,false,true});
            if(v<r.cost[j] || (v==r.cost[j] && (ns[i]+1<ns[j] || (ns[i]+1==ns[j] && i<r.prev[j])))){
                r.cost[j]=v;r.prev[j]=i;ns[j]=ns[i]+1;bestseg=seg;
            }
        }
        if(!std::isfinite(r.cost[j])) fail("course DP found no feasible partition");
        if(sink)sink({scope,logical_id,window_offset,j,r.prev[j],r.cost[r.prev[j]],bestseg,r.cost[j],true,true});
    }
    for(auto j=n;j;j=r.prev[j])r.ends.push_back(j);
    std::reverse(r.ends.begin(),r.ends.end());
    return r;
}
inline std::vector<std::size_t> course_region_lengths(ByteView raw,std::size_t span,double penalty,
        const CourseDpSink& sink={},std::size_t entry=0,std::uint64_t start=0){
    constexpr std::size_t unit=64u<<10;
    std::vector<CourseUnit> u;
    for(std::size_t i=0;i<raw.size();i+=unit)u.push_back(course_profile(raw.subspan(i,std::min(unit,raw.size()-i))));
    auto p=course_partition(u,span,1u<<20,penalty,sink,"region",entry,start);
    std::vector<std::size_t> lengths;std::size_t last=0;
    for(auto e:p.ends){auto off=std::min(e*unit,raw.size());lengths.push_back(off-last);last=off;}
    return lengths;
}
}
