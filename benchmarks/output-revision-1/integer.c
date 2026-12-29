/* Arithmetic and branch checks for x86-64 System V. No entry point. */
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;
__attribute__((noinline)) u64 mulr(u32 a, u32 b) { return (u64)(a % b) * 0x1f177d46u; }
__attribute__((noinline)) u64 mulq(u32 a, u32 b) { return (u64)(a / b) * 0x1f177d46u; }
__attribute__((noinline)) int sgn(unsigned char c, int flag, short *data) {
    i64 value = flag ? (i64)*data : (i64)((u32)c << 7);
    __builtin_memcpy(data + 4, &value, sizeof value);
    return 1;
}
__attribute__((noinline)) int flip(unsigned char c, int flag, short *data) {
    i64 value = flag ? (i64)((u32)c << 7) : (i64)*data;
    __builtin_memcpy(data + 4, &value, sizeof value);
    return 1;
}
__attribute__((noinline)) u64 plus_d(u32 a, u32 b) { return (u64)(a % b) + 0xffeaca00u; }
__attribute__((noinline)) u64 muls(int a, int b) { return (u64)(a % b) * 0x1f177d46u; }
__attribute__((noinline)) u64 high(u32 a, u32 b) { return (u64)(a % b) << 37; }
__attribute__((noinline)) u64 prod(u32 a, u32 b) { return ((u64)(a % b) + 2u) * ((u64)(a / b) + 0x10000u); }
__attribute__((noinline)) u64 sum(u32 a, u32 b) { return (u64)a * b + (a % b); }
__attribute__((noinline)) u64 narrow(u32 a, u32 b) { return (a % b) * 0x1f177d46u; }
__attribute__((noinline)) u64 mix64(u32 a, u32 b, u64 c) { return c ^ ((u64)(a % b) * 0x1f177d46u); }
