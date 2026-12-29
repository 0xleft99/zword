// SPDX-License-Identifier: Apache-2.0
// Emit the observed results of the actual compiled Java source.
public final class Oracle {
    public static void main(String[] args) {
        int[] inputs = {Integer.MIN_VALUE, -71, -7, -1, 0, 1, 2, 3, 4, 5, 6, 7, 31, 99, Integer.MAX_VALUE};
        for (int x : inputs) {
            for (int y : inputs) {
                int[] a = {x};
                int old = Probe.change(a, y);
                System.out.println(x + " " + y + " " + Probe.mix(x, y) + " "
                    + Peer.mix(x, y) + " " + Probe.diff(x, y) + " " + Probe.select(x, y)
                    + " " + Probe.loop(x, y) + " " + Probe.divide(x, y) + " "
                    + Probe.widen(x, y) + " " + old + " " + a[0] + " "
                    + Float.floatToRawIntBits(Probe.scale(x, y)) + " " + Probe.call(x, y)
                    + " " + Probe.packed(x, y));
            }
        }
    }
}
