/* Keep the arrays visible even with GCC's interprocedural optimizations.
 * An odd number of words puts the last one directly before the guard. */
typedef unsigned long word;

__attribute__((noinline, noipa)) word take(word *values, unsigned n) {
    word sum = 0;
    for (unsigned i = 0; i < n; ++i)
        sum += values[i];
    return sum;
}

__attribute__((noinline)) word table(word x) {
    word values[] = {x, x + 1, x + 2, x + 3, x + 4};
    return take(values, 5) + values[4];
}

__attribute__((noinline)) word short_table(word x) {
    word values[] = {x, x + 1, x + 2};
    return take(values, 3) + values[2];
}

/* Power-of-two array lengths can leave unused bytes below the stack
 * guard. Include lengths on both sides of the 64-field struct limit.
 * Each element is a separate word assignment in the test build. */
#define TWO(i) x+(i), x+(i)+1
#define FOUR(i) TWO(i), TWO((i)+2)
#define EIGHT(i) FOUR(i), FOUR((i)+4)
#define SIXTEEN(i) EIGHT(i), EIGHT((i)+8)
#define WORDS32(i) SIXTEEN(i), SIXTEEN((i)+16)
#define WORDS64(i) WORDS32(i), WORDS32((i)+32)
#define WORDS128(i) WORDS64(i), WORDS64((i)+64)
#define WORDS31(i) SIXTEEN(i), EIGHT((i)+16), FOUR((i)+24), TWO((i)+28), x+(i)+30
#define TABLE(n, ...) \
    __attribute__((noinline)) word table_##n(word x) { \
        word values[] = {__VA_ARGS__}; \
        _Static_assert(sizeof values / sizeof values[0] == n, "element count"); \
        return take(values, n) + values[n - 1]; \
    }

TABLE(4, FOUR(0))
TABLE(8, EIGHT(0))
TABLE(31, WORDS31(0))
TABLE(63, WORDS32(0), WORDS31(32))
TABLE(64, WORDS64(0))
TABLE(65, WORDS64(0), x+64)
TABLE(96, WORDS64(0), WORDS32(64))
TABLE(128, WORDS128(0))
TABLE(257, WORDS128(0), WORDS128(128), x+256)

int main(int argc, char **argv) {
    (void)argv;
    return table(argc) + short_table(argc) == 0;
}
