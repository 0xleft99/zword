// SPDX-License-Identifier: Apache-2.0
// Execute the generated Java methods before D8 compilation.
import java.lang.reflect.Method;
import java.util.Locale;

public final class LargeOracle {
    public static void main(String[] args) throws Exception {
        int[] grid = {Integer.MIN_VALUE, -71, -7, -1, 0, 1, 2, 3, 4, 5, 6, 7, 31, 99, Integer.MAX_VALUE};
        for (int value : grid) System.out.print(value + " ");
        System.out.println();
        for (int i = 0; i < 64; i++) {
            Class<?> owner = Class.forName(String.format(Locale.ROOT, "Block%02d", i));
            for (int j = 0; j < 64; j++) {
                String name = String.format(Locale.ROOT, "compute%02d", j);
                Method method = owner.getDeclaredMethod(name, int.class, int.class);
                StringBuilder record = new StringBuilder("L").append(owner.getName()).append("; ").append(name);
                for (int x : grid) {
                    for (int y : grid) {
                        record.append(' ').append((Integer) method.invoke(null, x, y));
                    }
                }
                System.out.println(record);
            }
        }
    }
}
