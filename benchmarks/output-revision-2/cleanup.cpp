// Synthetic unwind cases. Deliberately leave external calls unbound.
#define ENTRY extern "C" __attribute__((noinline))
extern "C" void close_item(int) noexcept;
extern "C" int sample(int);
extern "C" int fallback(int);
extern "C" void progress(int);

struct Guard {
    int v;
    ~Guard() { close_item(v); }
};

ENTRY int automatic(int x) {
    Guard f{x};
    return sample(x);
}

ENTRY int two(int x) {
    Guard f{x}, g{x + 1};
    return sample(x) + sample(x + 1);
}

ENTRY int caught(int x) {
    try { return sample(x); }
    catch (...) { return -1; }
}

ENTRY int combined(int x) {
    Guard f{x};
    try { return sample(x); }
    catch (...) { return fallback(x); }
}

ENTRY int intcase(int x) {
    try { return sample(x); }
    catch (int v) { return v; }
}

ENTRY int rethrown(int x) {
    Guard f{x};
    try { return sample(x); }
    catch (...) { progress(x); throw; }
}

ENTRY int throwing(int x) {
    if (x == 0) throw 42;
    return x;
}

ENTRY int guarded(int x) {
    try {
        Guard f{x};
        return sample(x);
    } catch (int v) {
        return v;
    } catch (...) {
        return -2;
    }
}

ENTRY int relay(int x) {
    try { return guarded(x); }
    catch (...) { throw; }
}

ENTRY int layered(int x) {
    Guard f{x};
    for (int j = 0; j < 5; j++) {
        try {
            Guard g{x};
            x += sample(j);
        } catch (int v) {
            x += v;
        }
    }
    return x;
}
