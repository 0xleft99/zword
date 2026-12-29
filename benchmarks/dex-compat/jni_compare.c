// SPDX-License-Identifier: Apache-2.0
// Only for the freestanding, self-compiled JniProbe fixture. The two
// translation units share independent declarations extracted by javac -h.
#include "signatures.h"

#define ORIGINAL(name) Java_zword_fixture_JniProbe_##name
#define VIEW(name) projected_Java_zword_fixture_JniProbe_##name
#define CHECK(id, name, ...) do { \
    if (ORIGINAL(name)(__VA_ARGS__) != VIEW(name)(__VA_ARGS__)) return id; \
} while (0)

static unsigned char handles[256];

__attribute__((used, noinline))
int run_checks(void) {
    uint32_t a = 0x31415926U;
    uint32_t b = 0xf71a939bU;
    const uint32_t edge[] = {0, 1, 0xffffffffU, 0x80000000U, 0x7fffffffU, 255, 65535, 0x80000001U};
    for (unsigned i = 0; i < TRIALS; ++i) {
        a = 1664525U * a + 1013904223U;
        b ^= b << 13;
        b ^= b >> 17;
        b ^= b << 5;
        uint32_t lo = i < 64 ? edge[i % 8] : a;
        uint32_t hi = i < 64 ? edge[i / 8] : b;
        // Stay in the defined domain of the original signed multiply
        // and addition. Exercise both halves of each signed jlong.
        jint x = (jint)lo / 4;
        jint y = (jint)hi;
        jlong n = (jlong)((uint64_t)lo | (uint64_t)hi << 32);
        void *first = (i & 1) ? &handles[lo & 255] : 0;
        void *other = (i & 2) ? &handles[hi & 255] : 0;
        void *env = &handles[13];
        void *receiver = &handles[35];
        CHECK(1, mix, env, receiver, x, y);
        CHECK(2, read_1name, env, receiver, first, n, other);
        CHECK(3, select__I, env, receiver, y > 2147483636 ? 2147483636 : y);
        CHECK(4, select__J, env, receiver, n);
        CHECK(5, pick___3Ljava_lang_String_2, env, receiver, first);
        CHECK(6, pick___3_3B, env, receiver, other);
        CHECK(7, copy, env, receiver, first, other, receiver, first, 0, other);
        CHECK(8, label, env, receiver, first);
        // Neither function returns a value. Count only that they returned.
        ORIGINAL(touch)(env, receiver, y);
        VIEW(touch)(env, receiver, y);
    }
    return 0;
}

// The freestanding executables need only the Linux process exit ABI.
// Enter with the kernel-provided stack alignment and preserve the test
// status returned in the architecture's first result register.
__attribute__((naked, noreturn))
void _start(void) {
#if defined(__aarch64__)
    __asm__("bl run_checks\nmov x8, #93\nsvc #0");
#elif defined(__arm__)
    __asm__("bl run_checks\nmovs r7, #1\nsvc #0");
#elif defined(__x86_64__)
    __asm__("call run_checks\nmov %eax,%edi\nmov $60,%eax\nsyscall");
#elif defined(__i386__)
    __asm__("call run_checks\nmov %eax,%ebx\nmov $1,%eax\nint $0x80");
#else
#error Unsupported fixture architecture
#endif
}
