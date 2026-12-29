/* #135. Standalone ARMv7 PIE with a fifth argument on the stack. */
extern int printf(const char*, ...);
extern int snprintf(char*, unsigned, const char*, ...);
char output[256];
__attribute__((noinline)) void make_path(const char *root) {
    printf("set path:%s\n", root);
    snprintf(output, sizeof output, "%s/%s", root, "config.dat");
}
