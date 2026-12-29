/* System V AMD64. Use GCC -O2 -fipa-ra and again with -fno-ipa-ra. */
#include <stdio.h>

typedef struct { double sum, product; } Pair;

__attribute__((noinline)) static double half(double x) { return x * 0.5; }
__attribute__((noinline)) static int inc(int x) { return x + 1; }

__attribute__((noinline)) Pair mkdd(double x, double y) {
    return (Pair){ x + y, x * y };
}

__attribute__((noinline)) double consume(double x, double y) {
    Pair p = mkdd(x, y);
    return p.sum - p.product;
}

int main(int argc, char **argv) {
    (void)argv;
    double h = half(argc);
    printf("%d %f\n", inc(argc), h);
    return 0;
}
