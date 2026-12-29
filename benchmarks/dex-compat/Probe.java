// SPDX-License-Identifier: Apache-2.0
// Compile only Probe.class and Peer.class with D8. Oracle runs on the host JVM.
public final class Probe {
    private Probe() {}

    public static int mix(int x, int y) {
        return ((x * 31) + y) ^ (x >>> 7);
    }

    public static int diff(int x, int y) {
        return x < y ? y - x : x - y;
    }

    public static int select(int x, int y) {
        switch (x) {
            case -71: return y + 1;
            case 3: return y * 7;
            case 99: return y - 1;
            default: return x ^ y;
        }
    }

    public static int packed(int x, int y) {
        switch (x & 7) {
            case 0: return y * 19;
            case 1: return y - 11;
            case 2: return y * 17;
            case 3: return y ^ 12;
            case 4: return y + 6;
            case 5: return y - 1;
            case 6: return y * 5;
            default: return y ^ x;
        }
    }

    public static int loop(int x, int y) {
        for (int i = 0; i < (x & 7); i++) y = y * 3 + i;
        return y;
    }

    public static int divide(int x, int y) {
        try {
            return x / y;
        } catch (ArithmeticException ex) {
            return 43;
        }
    }

    public static long widen(int x, int y) {
        return ((long) x << (y & 63)) ^ y;
    }

    public static int change(int[] a, int delta) {
        int old = a[0];
        a[0] = old + delta;
        return old;
    }

    public static float scale(float x, float y) { return (x * 0.25f) - y; }
    public static int call(int x, int y) { return Peer.mix(x, y) + 1; }
    public static String text() { return "Zword / shared"; }
    public static native int nativeRead(long handle, String name);
}

final class Peer {
    private Peer() {}
    public static int mix(int x, int y) { return (x ^ (y - 1)) + 42; }
    public static String text() { return "Zword / shared"; }
}
