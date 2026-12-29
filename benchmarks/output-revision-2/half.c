// Freestanding, optimized NEON kernels. Routines operate on complete
// vectors, with no partial-vector memory accesses or external calls.
#include <arm_neon.h>
#define ENTRY __attribute__((visibility("default"), noinline))
#ifdef UNROLL
#define REPEAT _Pragma("clang loop unroll_count(64)")
#else
#define REPEAT _Pragma("clang loop unroll(disable)")
#endif

ENTRY void add_half(float16_t *out, const float16_t *a, const float16_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        unsigned long at = 8ul*i;
        vst1q_f16(out + at, vaddq_f16(vld1q_f16(a + at), vld1q_f16(b + at)));
    }
}

ENTRY void small_half(float16_t *out, const float16_t *a, const float16_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        unsigned long at = 4ul*i;
        vst1_f16(out + at, vmul_f16(vld1_f16(a + at), vld1_f16(b + at)));
    }
}

ENTRY void diff_half(float16_t *out, const float16_t *a, const float16_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        unsigned long at = 8ul*i;
        vst1q_f16(out + at, vsubq_f16(vld1q_f16(a + at), vld1q_f16(b + at)));
    }
}

ENTRY void clamp_half(float16_t *out, const float16_t *a, const float16_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        unsigned long at = 8ul*i;
        vst1q_f16(out + at, vmaxnmq_f16(vld1q_f16(a + at), vld1q_f16(b + at)));
    }
}

ENTRY void accumulate_half(float16_t *out, const float16_t *a, const float16_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        unsigned long at = 8ul*i;
        float16x8_t c = vld1q_f16(out + at);
        vst1q_f16(out + at, vfmaq_f16(c, vld1q_f16(a + at), vld1q_f16(b + at)));
    }
}

ENTRY void multiply_lane(float16_t *out, const float16_t *a, const float16_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        unsigned long at = 8ul*i;
        float16x8_t m = vld1q_f16(b + at);
        vst1q_f16(out + at, vmulq_laneq_f16(vld1q_f16(a + at), m, 7));
    }
}

ENTRY void sqrt_half(float16_t *out, const float16_t *a, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i)
        vst1q_f16(out + 8ul*i, vsqrtq_f16(vld1q_f16(a + 8ul*i)));
}

ENTRY void widen_half(float *out, const float16_t *a, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        float16x8_t value = vld1q_f16(a + 8ul*i);
        vst1q_f32(out + 8ul*i, vcvt_f32_f16(vget_low_f16(value)));
        vst1q_f32(out + 8ul*i + 4, vcvt_high_f32_f16(value));
    }
}

ENTRY void narrow_half(float16_t *out, const float *a, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        float16x4_t lo = vcvt_f16_f32(vld1q_f32(a + 8ul*i));
        vst1q_f16(out + 8ul*i, vcvt_high_f16_f32(lo, vld1q_f32(a + 8ul*i + 4)));
    }
}

ENTRY void compare_half(uint16_t *out, const float16_t *a, const float16_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        unsigned long at = 8ul*i;
        vst1q_u16(out + at, vcgeq_f16(vld1q_f16(a + at), vld1q_f16(b + at)));
    }
}
