// SPDX-License-Identifier: Apache-2.0
package zword.fixture;

public final class JniProbe {
    static { System.loadLibrary("probe"); }

    private JniProbe() {}
    public static native int mix(int x, int y);
    public static native int read_name(String text, long value, int[] dest);
    public static native int select(int x);
    public static native int select(long x);
    public static native int pick(String[] values);
    public static native int pick(byte[][] values);
    public native String[][] copy(Object[][] a, String b, int[][] c, byte[] d, Throwable e, Class<?> f);
    public static native String label(String input);
    public static native void touch(int n);
}
