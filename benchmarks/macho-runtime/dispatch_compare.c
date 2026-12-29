// Freestanding Linux harness for the self-built Directions leaf only.
// The original and the unmodified C export are separate translation units.
#include <stdint.h>

// The earlier debug x86-64 output exposes the value left in RAX. Test
// that register as a machine observation, without inferring a Swift result.
#ifdef COMPARE_RAX
#define RESULT uint64_t
#else
#define RESULT void
#endif
#ifdef WIDE_TAG
typedef uint64_t machine_tag;
#else
typedef uint32_t machine_tag;
#endif
extern RESULT original(uint64_t, machine_tag, uint32_t);
extern RESULT recovered(uint64_t, machine_tag, uint32_t);

static const uint32_t edges[] = {
    0, 1, 2, 3, 4, 7, 126, 127, 128, 253, 254, 255, 256, 257,
    510, 511, 512, 65277, 65278, 65279, 65280, 65534, 65535, 65536,
    16776957, 16776958, 16776959, 16776960, 0x7fffffff, 0x80000000,
    0xfffffffe, 0xffffffff,
};
#define COUNT (sizeof edges / sizeof edges[0])

// Model the observed encoding. The callee adds one to the input count
// as a 32-bit quantity. Test the wraparound case as a raw machine input.
static unsigned width(uint32_t count) {
    if (count < 255) return 0;
    if (count == UINT32_MAX || count < 65279) return 1;
    if (count < 16776959) return 2;
    return 4;
}

static uint32_t sample(uint32_t *state) {
    *state = 1664525u * *state + 1013904223u;
    return *state;
}

struct counters {
    uint32_t trials, original_errors, export_errors, disagreements;
    uint32_t rows[2][5];
    uint32_t register_errors;
};

__attribute__((used))
int run_checks(void) {
    static struct counters out;
    uint32_t state = 20261227;
    for (uint32_t i = 0; i < COUNT * COUNT + 65536; i++) {
        uint32_t tag, count;
        if (i < COUNT * COUNT) {
            tag = edges[i % COUNT];
            count = edges[i / COUNT];
        } else {
            // Sample both branch directions and all four store widths.
            static const uint32_t masks[] = {255, 32767, 0x7fffff, UINT32_MAX};
            tag = sample(&state) & ((i & 4) ? UINT32_MAX : 255);
            count = sample(&state) & masks[i & 3];
        }

        // Keep the multi-byte store at byte offset 8 naturally aligned.
        _Alignas(16) uint8_t a[24], b[24], expected[24];
        for (unsigned j = 0; j < sizeof a; j++)
            a[j] = b[j] = expected[j] = (uint8_t)(i * 71 + j * 53 + 109);

        unsigned bytes = width(count);
        out.rows[tag >= 255][bytes]++;
        if (tag) expected[7] = (uint8_t)(tag + 1);
        uint64_t upper = ((uint64_t)tag + 1) / 256;
        for (unsigned j = 0; j < bytes; j++)
            expected[8 + j] = (uint8_t)(upper >> (8 * j));

#ifdef COMPARE_RAX
        // Both functions must see the same address when comparing RAX.
        uint64_t reg = original((uint64_t)&b[7], tag, count);
        for (unsigned j = 0; j < sizeof a; j++) {
            a[j] = b[j];
            b[j] = (uint8_t)(i * 71 + j * 53 + 109);
        }
        out.register_errors += reg != recovered((uint64_t)&b[7], tag, count);
#else
        machine_tag arg = tag;
#ifdef WIDE_TAG
        // The ABI defines only the low 32 bits. Exercise the high half
        // on alternate machine inputs when the export retains all of RSI.
        if (i & 1) arg |= (uint64_t)(~i) << 32;
#endif
        original((uint64_t)&a[7], arg, count);
        recovered((uint64_t)&b[7], arg, count);
#endif
        unsigned left = 0, right = 0, different = 0;
        for (unsigned j = 0; j < sizeof a; j++) {
            left |= a[j] ^ expected[j];
            right |= b[j] ^ expected[j];
            different |= a[j] ^ b[j];
        }
        out.trials++;
        out.original_errors += !!left;
        out.export_errors += !!right;
        out.disagreements += !!different;
    }

#if defined(__aarch64__)
    register uint64_t fd __asm__("x0") = 1;
    register const struct counters *buffer __asm__("x1") = &out;
    register uint64_t size __asm__("x2") = sizeof out;
    register uint64_t nr __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(fd) : "r"(buffer), "r"(size), "r"(nr) : "memory");
#elif defined(__x86_64__)
    uint64_t fd;
    __asm__ volatile("syscall" : "=a"(fd) : "0"(1), "D"(1), "S"(&out), "d"(sizeof out)
                     : "rcx", "r11", "memory");
#else
#error Unverified ABI
#endif
    return fd != sizeof out;
}

__attribute__((naked, noreturn))
void _start(void) {
#if defined(__aarch64__)
    __asm__("bl run_checks\nmov x8, #93\nsvc #0");
#elif defined(__x86_64__)
    __asm__("call run_checks\nmov %eax,%edi\nmov $60,%eax\nsyscall");
#endif
}
