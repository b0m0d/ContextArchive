#include "ac/course_dp.hpp"
#include <iostream>
#include <random>
#include <stdexcept>
using namespace ac;
void check(bool p){if(!p)throw std::runtime_error("check failed");}
int main(){
    auto unit=[](double x,unsigned size=65536){CourseUnit u;u.features[0]=x;u.bytes=size;return u;};
    auto sample=std::vector<CourseUnit>{unit(0),unit(0),unit(1),unit(1)};
    auto a=course_partition(sample,4,4u<<16,.2);
    check(a.ends==std::vector<std::size_t>({2,4}));
    std::vector<double> expect{0,.2,.2,.4,.4};
    for(std::size_t i=0;i<expect.size();++i)check(std::abs(expect[i]-a.cost[i])<1e-10);
    check(course_partition({},4,100,.2).ends.empty());
    auto tie=course_partition({unit(0),unit(0),unit(0)},2,3u<<16,0);
    check(tie.ends==std::vector<std::size_t>({1,3}));
    bool bad=false;try{(void)course_partition(sample,4,7,.2);}catch(const Error&){bad=true;} check(bad);
    std::mt19937 rd(712211); std::size_t cases=0;
    for(int t=0;t<300;++t){
        std::size_t n=1+rd()%9,span=1+rd()%n;
        unsigned cap=600+rd()%2000; double pen=(rd()%8)/16.;
        std::vector<CourseUnit> us;
        for(std::size_t i=0;i<n;++i){
            auto u=unit((rd()%5)/4.,1+rd()%500); u.hard_before=i>0 && rd()%4==0;us.push_back(u);
        }
        auto actual=course_partition(us,span,cap,pen); double best=1e100;
        for(unsigned mask=0;mask<(1u<<(n-1));++mask){
            std::size_t i=0; double cost=0; bool ok=true;
            for(std::size_t j=1;j<=n;++j){if(j!=n && !(mask&(1u<<(j-1))))continue;
                unsigned bytes=0;double sx=0;
                for(auto k=i;k<j;++k){bytes+=us[k].bytes;sx+=us[k].features[0]*us[k].bytes;
                    if(k!=i && us[k].hard_before)ok=false;}
                if(bytes>cap || j-i>span)ok=false;
                const double mean=sx/bytes;
                for(auto k=i;k<j;++k){double diff=us[k].features[0]-mean;cost+=us[k].bytes/65536.*diff*diff;}
                cost+=pen;i=j;
            }
            if(ok)best=std::min(best,cost);
        }
        check(std::abs(best-actual.cost.back())<1e-10);++cases;
    }
    Bytes z((1u<<16)+1,0);
    check(course_region_lengths(z,1,.2)==std::vector<std::size_t>({65536,1}));
    auto f=course_profile(z);check(f.features[0]==1 && f.features[1]==0 && f.features[5]==0);
    std::cout<<"course DP: hand example, tie breaks, hard boundaries, byte caps and "<<cases<<" brute-force cross checks passed\n";
}
