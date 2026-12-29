// Self-contained input for the offline AArch64 regression. No runtime or imports.
typedef unsigned char u8;
typedef unsigned short u16;
typedef signed short i16;
typedef unsigned int u32;
typedef signed int i32;
typedef unsigned long long u64;
typedef float f32;
#define ENTRY __attribute__((visibility("default"), noinline))

ENTRY u32 filter(u8 *dst, const u8 *a, const u8 *b, int n) {
    unsigned sum = 0;
    for (int i = 0; i < n; i++) {
        int z = ((int)a[i] * 3 + b[i] + 2) >> 2;
        unsigned val = z < 24 ? 24 : z > 232 ? 232 : z;
        sum += val;
        dst[i] = val;
    }
    return sum;
}

ENTRY u64 stats8(const u8 *p, int n) {
    u64 s = 0;
    u32 peak = 0, sm = 255;
    for (int i = 0; i < n; i++) {
        s += p[i];
        if (p[i] > peak) peak = p[i];
        if (p[i] < sm) sm = p[i];
    }
    return s + n * (peak - sm);
}

ENTRY unsigned blend(u8 *restrict out, const u8 *a, const u8 *b, int n) {
    u32 sum = 0;
    for (int i = 0; i < n; i++) {
        u32 x = (a[i] + b[i] + 1) >> 1;
        sum += x;
        out[i] = x;
    }
    return sum;
}

ENTRY u32 average(const u8 *p, unsigned n) {
    u32 a = 0;
    for (unsigned i = 0; i < n; i++) a += p[i];
    return n ? a / n : 0;
}

ENTRY unsigned gradient(u16 *dst, const unsigned char *a, const unsigned char *b, int n) {
    unsigned sum = 0;
    for (int i = 0; i < n; i++) {
        int x = (int)a[i] - b[i];
        x = x < 0 ? -x : x;
        sum += x * x;
        dst[i] = x;
    }
    return sum;
}

ENTRY u32 distance(const i16 *a, const i16 *b, int n) {
    u32 result = 0;
    for (int i = 0; i < n; i++) {
        int t = a[i] - b[i];
        result += t < 0 ? -t : t;
    }
    return result;
}

ENTRY u32 gray(u8 *out, const u8 *restrict rgba, u32 n) {
    unsigned count = 0;
    for (unsigned j = 0; j < n; j++) {
        unsigned i = j * 4;
        unsigned value = (77 * rgba[i] + 150 * rgba[i+1] + 29 * rgba[i+2] + 128) >> 8;
        count += value > 200;
        out[j] = (u8)value;
    }
    return count;
}

ENTRY unsigned narrow(i16 *restrict a, const i32 *b, int n) {
    unsigned sum = 0;
    for (int i = 0; i < n; i++) {
        i32 v = b[i] >> 7;
        v = v > 32767 ? 32767 : v < -32768 ? -32768 : v;
        a[i] = v;
        sum += (u32)v;
    }
    return sum;
}

ENTRY unsigned matrix(i32 *out, const u8 *a, const u8 *b, int n) {
    unsigned result = 0;
    for (int i = 0; i < n; i++) {
        unsigned c = 0;
        for (int j = 0; j < 64; j++) c += a[64*i+j] * b[j];
        out[i] = (int)c;
        result += c;
    }
    return result;
}

ENTRY u32 sumprod(const u16 *a, const u16 *b, unsigned n) {
    u32 result = 0;
    for (unsigned i = 0; i < n; i++) result += (unsigned)a[i] * b[i];
    return result;
}

ENTRY int audio(i16 *out, const i16 *a, const i16 *b, int n) {
    for (int i = 0; i < n; i++) {
        int x = ((int)a[i] + b[i] + 1) >> 1;
        out[i] = (short)x;
    }
    return n;
}

ENTRY f32 norm(f32 *restrict x, const f32 *a, const f32 *b, unsigned n) {
    f32 cost = 0;
    for (unsigned i = 0; i < n; i++) {
        f32 r = a[i] * 0.8f + b[i] * 0.2f;
        cost += r * r;
        x[i] = r;
    }
    return cost;
}

ENTRY unsigned sparse(unsigned *p, unsigned n, unsigned seed) {
    unsigned r = seed;
    for (unsigned i = 0; i < n; i++) {
        unsigned v = p[i];
        if (v % 19 == 17) continue;
        switch (v & 15) {
        case 0: r = r * 3 + v; break;
        case 1: r = v - r; break;
        case 2: r -= v / 5; break;
        case 3: r += r >> 2; break;
        case 4: r ^= v << 3; break;
        case 5: r += (v >> 7) * r; break;
        case 6: r = (r ^ v) >> 8; break;
        case 7: r = v & r; break;
        case 8: r = (r + v) % 97; break;
        case 9: r = v > r ? r : v; break;
        case 10: if (r & 1) r += v; break;
        case 11: r = (v * r + 31) >> 5; break;
        case 12: r %= v | 1; break;
        case 13: r = v + 3; break;
        case 14: r += (r & 1) ? 2 : 7; break;
        default: r += 99;
        }
        p[i] = r;
    }
    return r;
}

ENTRY u32 count(const u8 *p, unsigned n) {
    u32 s = 0;
    for (unsigned i = 0; i < n; i++) s += __builtin_popcount(p[i]);
    return s;
}

ENTRY u32 boundaries(int a, int b, int c, int d, int e, int f, int g, int h) {
    return (a > b && c != 8 && d >= 0 && f == g && b < d && (e < (h & 123) || a == 3)) ? c : b;
}
