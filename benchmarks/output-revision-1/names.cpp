// Distinct overloads would otherwise both appear as lab::Meter_int::bump.
// Keep the calls in the final image so both definitions and uses are tested.
namespace lab {
template<typename T> struct Meter {
    T count;
    __attribute__((noinline)) T bump(int step) { return count += step; }
    __attribute__((noinline)) T bump(short step) { return count -= step; }
    __attribute__((noinline)) T operator+(T x) const { return count + x; }
};
template<typename T>
__attribute__((noinline)) T combine(const Meter<T>& a, const Meter<T>& b) {
    return a.count + b.count;
}
__attribute__((abi_tag("local"),noinline)) int finish(int x) { return x + 3; }
}

extern "C" __attribute__((visibility("default"), noinline))
int collect_ticks(lab::Meter<int> *a, lab::Meter<int> *b, int step) {
    int x = a->bump(step);
    int y = b->bump(static_cast<short>(step));
    return lab::finish(lab::combine(*a, *b) + (*a + x) + y) + 1;
}
