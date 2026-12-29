/* A small polymorphic hierarchy. Use a real static libstdc++ on GNU/Linux.
 * Cross-target fixtures need only the layouts of the two RTTI classes
 * below. They are linked for inspection, never run. */
#ifdef STANDALONE_RTTI
namespace __cxxabiv1 {
struct __class_type_info {
    virtual int tag();
};
struct __si_class_type_info : __class_type_info {
    int tag() override;
};
int __class_type_info::tag() { return 1; }
int __si_class_type_info::tag() { return 2; }
}
#endif

struct Gauge {
    int value;
    virtual int update(int delta);
    static int scale(int delta);
};

struct ScaledGauge : Gauge {
    int update(int delta) override;
};

__attribute__((noinline)) int Gauge::update(int delta) { return value += delta; }
__attribute__((noinline)) int Gauge::scale(int delta) { return 2 * delta + 1; }
__attribute__((noinline)) int ScaledGauge::update(int delta) { return value += 2 * delta; }

extern "C" __attribute__((visibility("default"), noinline))
int record_delta(Gauge *gauge, int delta) {
    return gauge->update(delta) + 3;
}

extern "C" __attribute__((visibility("default")))
int test_gauges(int n) {
    Gauge a;
    ScaledGauge b;
    a.value = 7;
    b.value = 9;
    return record_delta(&a, n) + record_delta(&b, n) + Gauge::scale(n);
}

#ifndef STANDALONE_RTTI
int main(int argc, char **) { return test_gauges(argc) == 0; }
#endif
