// The two builds use the same source with different unroll requests.
// All lengths below are in complete vectors. No executable entry point.
#include <arm_neon.h>

#define ENTRY __attribute__((visibility("default"), noinline))
#ifdef UNROLL
#define REPEAT _Pragma("clang loop unroll_count(64)")
#else
#define REPEAT _Pragma("clang loop unroll(disable)")
#endif

ENTRY void pack_positive(uint8_t *dst, const int16_t *in, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        int16x8_t a = vld1q_s16(in + 16ul*i);
        int16x8_t b = vld1q_s16(in + 16ul*i + 8);
        uint8x8_t low = vqrshrun_n_s16(a, 4);
        vst1q_u8(dst + 16ul*i, vqrshrun_high_n_s16(low, b, 4));
    }
}

ENTRY void pack_round(uint8_t *dst, const uint16_t *in, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i)
        vst1_u8(dst + 8ul*i, vrshrn_n_u16(vld1q_u16(in + 8ul*i), 7));
}

ENTRY void pack_sat(uint16_t *dst, const uint32_t *in, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i)
        vst1_u16(dst + 4ul*i, vqrshrn_n_u32(vld1q_u32(in + 4ul*i), 12));
}

ENTRY void signed_scale(int16_t *dst, const int16_t *in, const int16_t *shifts, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        int16x8_t a = vld1q_s16(in + 8ul*i);
        int16x8_t b = vld1q_s16(shifts + 8ul*i);
        vst1q_s16(dst + 8ul*i, vrshlq_s16(a, b));
    }
}

ENTRY void signed_scale_sat(int32_t *dst, const int32_t *in, const int32_t *shifts, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        int32x4_t a = vld1q_s32(in + 4ul*i);
        int32x4_t b = vld1q_s32(shifts + 4ul*i);
        vst1q_s32(dst + 4ul*i, vqrshlq_s32(a, b));
    }
}

ENTRY void add_rounded(uint16_t *dst, const uint16_t *in, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        uint16x8_t a = vld1q_u16(dst + 8ul*i);
        uint16x8_t b = vld1q_u16(in + 8ul*i);
        vst1q_u16(dst + 8ul*i, vrsraq_n_u16(a, b, 4));
    }
}

ENTRY void top_sum(uint16_t *dst, const uint32_t *a, const uint32_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        uint32x4_t x = vld1q_u32(a + 4ul*i);
        uint32x4_t y = vld1q_u32(b + 4ul*i);
        vst1_u16(dst + 4ul*i, vaddhn_u32(x, y));
    }
}

ENTRY void top_difference(int16_t *dst, const int32_t *a, const int32_t *b, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i) {
        int16x4_t x = vrsubhn_s32(vld1q_s32(a + 8ul*i), vld1q_s32(b + 8ul*i));
        int16x8_t y = vrsubhn_high_s32(x, vld1q_s32(a + 8ul*i + 4), vld1q_s32(b + 8ul*i + 4));
        vst1q_s16(dst + 8ul*i, y);
    }
}

ENTRY void amplify_positive(uint16_t *dst, const int16_t *in, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i)
        vst1q_u16(dst + 8ul*i, vqshluq_n_s16(vld1q_s16(in + 8ul*i), 3));
}

ENTRY void amplify_wide(uint64_t *dst, const uint64_t *in, unsigned count) {
    REPEAT
    for (unsigned i = 0; i < count; ++i)
        vst1q_u64(dst + 2ul*i, vqshlq_n_u64(vld1q_u64(in + 2ul*i), 31));
}
