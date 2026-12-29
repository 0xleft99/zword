// Two different source declarations can have one machine representation.
// Keep the exported names identical across these builds.
#define ENTRY __attribute__((noinline, visibility("default")))
#ifdef INT_FIRST
ENTRY double first_real(int scale, double base, double step) {
#else
ENTRY double first_real(double base, int scale, double step) {
#endif
    return base + step * (double)scale;
}
ENTRY double first_int(int scale, double base, double step) {
    return base + step * (double)scale;
}
ENTRY double use_first_real(double level, int times, double step) {
#ifdef INT_FIRST
    return first_real(times + 2, level + .5, step * .25) + 1.0;
#else
    return first_real(level + .5, times + 2, step * .25) + 1.0;
#endif
}
ENTRY double use_first_int(int times, double level, double step) {
    return first_int(times + 2, level + .5, step * .25) + 1.0;
}
ENTRY void store_real(float *out, float input, int count) {
    *out = input + (float)count;
}
ENTRY void use_store(float *out, float input) {
    store_real(out, input * 2.0f, 11);
}
#ifdef RETURN_POINTER
typedef float *bias_result;
#else
typedef void bias_result;
#endif
ENTRY bias_result add_bias(float *dst, const float *src, unsigned n, float bias) {
    while (n--) *dst++ = *src++ + bias;
#ifdef RETURN_POINTER
    return dst;
#endif
}
ENTRY bias_result use_bias(float *dst, const float *src, unsigned n) {
#ifdef RETURN_POINTER
    float *end = add_bias(dst, src, n, 0.25f);
#else
    add_bias(dst, src, n, 0.25f);
#endif
    dst[0] += 1.0f;
#ifdef RETURN_POINTER
    return end;
#endif
}
ENTRY double pure_float(double x, double y) {
    return x - y * y;
}
ENTRY double invoke_float(double x) {
    return pure_float(x * .5, x - 1.0) + 2.0;
}
ENTRY int mixed_integer(double x, int n) {
    return (int)(x * (double)n);
}
ENTRY int use_mixed_integer(double x, int n) {
    return mixed_integer(x + .5, n + 3) - 4;
}
ENTRY float choose_number(float x, float y, unsigned select) {
    return select ? x : y;
}
ENTRY float call_choose(float x, float y, unsigned select) {
    float v = choose_number(x + .5f, y * .25f, select);
    return v * 2.0f;
}
ENTRY double via_pointer(double (*fn)(double, int), double v, int i) {
    return fn(v + .5, i + 1) + 2.0;
}
ENTRY double compose(double v) {
    return pure_float(v, pure_float(v + .5, v * 2.0));
}
