/* Local link-time definitions only. No fixture loads or runs this library. */
int printf(const char *fmt, ...) {
    return *fmt;
}

int snprintf(char *s, unsigned n, const char *fmt, ...) {
    return n ? (*s = *fmt) : 0;
}
