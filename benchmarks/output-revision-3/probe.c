// Independent Windows x64 fixtures. Only the test runner reads the PE.
// No reference decompiler output or third-party application code.
#include <stdint.h>
#include <wchar.h>
#include <immintrin.h>

#define EXPORT __declspec(dllexport) __declspec(noinline)
__declspec(dllimport) int __stdcall MessageBoxW(void *, const wchar_t *, const wchar_t *, unsigned);

struct Entry {
    const uint16_t *items;
    int32_t adjustment;
    uint16_t mask;
};

EXPORT int64_t signed_load(const int16_t *items) {
    return *items;
}

EXPORT uint64_t word_load(const uint32_t *items) {
    return *items;
}

EXPORT uint32_t indirect_word(const uint32_t *const *values) {
    return **values;
}

EXPORT uint32_t field_read(const struct Entry *item) {
    return (uint32_t)item->items[1] + item->mask;
}

EXPORT uint64_t field_negative(const struct Entry *item) {
    return (int64_t)item->adjustment + item->mask;
}

EXPORT uint32_t change_word(uint32_t *items, uint32_t n) {
    uint32_t old = *items;
    *items = n;
    return old;
}

EXPORT uint32_t gather(const unsigned char *data, size_t len) {
    uint32_t result = 0;
    while (len--) {
        result = (result << 3) ^ *data++;
    }
    return result;
}

EXPORT uint32_t exact_slice(void) {
    // The slice ends in the middle of a larger string.
    return gather((const unsigned char *)"雨雪山川", 6) + 13;
}

struct Slice {
    const unsigned char *items;
    size_t length;
};

EXPORT uint32_t pair_sum(const struct Slice *item) {
    return gather(item->items, item->length) + 41;
}

EXPORT uint32_t stored_slice(void) {
    struct Slice item;
    item.items = (const unsigned char *)"雨雪山川";
    item.length = 6;
    return pair_sum(&item) + 17;
}

EXPORT int wide_caption(void) {
    return MessageBoxW(0, L"春风入画", L"青山", 0) + 1;
}

EXPORT uint32_t dense(uint32_t key, uint32_t n) {
    switch (key) {
    case 0: return n + 713;
    case 1: return n ^ 41;
    case 2: case 7: return n * 67;
    case 3: return n & 37;
    case 4: return n >> 3;
    case 5: return (n | 18) - 3;
    case 6: return n - 17;
    case 8: return (n & 76) ^ 95;
    default: return n ^ 53;
    }
}

EXPORT uint32_t shifted(uint32_t key, uint32_t n) {
    switch (key) {
    case 37: return n + 713;
    case 38: return n ^ 41;
    case 39: case 44: return n * 67;
    case 40: return n & 37;
    case 41: return n >> 3;
    case 42: return (n | 18) - 3;
    case 43: return n - 17;
    case 45: return (n & 76) ^ 95;
    default: return n ^ 53;
    }
}

EXPORT uint32_t sparse(uint32_t key, uint32_t n) {
    switch (key) {
    case 7: return n + 713;
    case 111: return n ^ 41;
    case 1531: case 4059: return n * 67;
    case 3053: return n & 37;
    case 4000: return n >> 3;
    case 8002: return (n | 18) - 3;
    case 17041: return n - 17;
    default: return n ^ 53;
    }
}

EXPORT int32_t saturating(int32_t left,int32_t right) {
    int64_t wide=(int64_t)left+right;
    return wide>INT32_MAX ? INT32_MAX : wide<INT32_MIN ? INT32_MIN : (int32_t)wide;
}

EXPORT void compare_bytes(const __m128i *a, const __m128i *b, __m128i *out) {
    *out = _mm_cmpeq_epi8(*a, *b);
}

EXPORT void packed_floats(const __m128 *a, const __m128 *b, __m128 *out) {
    *out = _mm_mul_ps(_mm_add_ps(*a,*b),*b);
}

EXPORT void signed_bytes(const __m256i *a, const __m256i *b, __m256i *out) {
    *out = _mm256_subs_epi8(*a, *b);
}

int main(void) {
    return 0;
}
