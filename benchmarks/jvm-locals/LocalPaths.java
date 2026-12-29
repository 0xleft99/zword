// Inputs for the closed, independently checked set of numeric operations.
public final class LocalPaths {
    public static int choose(int x, int y) {
        int v;
        if (x > y) v = x - y;
        else v = y + x;
        return v ^ y;
    }

    public static int run(int x, int y) {
        int v = x;
        for (int i = 0; i < (y & 7); i++) v = (v * 31) ^ (y >>> i);
        return v;
    }

    public static int dense(int x, int y) {
        int v;
        switch (x & 3) {
            case 0: v = y - 1; break;
            case 1: v = x + 2; break;
            case 2: v = x ^ y; break;
            default: v = x * 3;
        }
        return v;
    }

    public static int sparse(int x, int y) {
        switch (x) {
            case -30000: return y;
            case -1: return y + x;
            case 9999: return x - y;
            default: return y ^ x;
        }
    }

    public static int guarded(int x, int y) {
        int value = x + 23;
        try {
            value = value ^ y;
            return x / y;
        } catch (ArithmeticException e) {
            return value;
        }
    }

    public static long pair(long x, int shift) {
        long v = x << shift;
        return v ^ x;
    }

    public static double fraction(double x, double y) {
        double v = x + y;
        return v * (x - y);
    }

    public static int array(int[] v, int x) {
        int i = x & 1;
        int old = v[i];
        v[i] = old + x;
        return old;
    }
}
