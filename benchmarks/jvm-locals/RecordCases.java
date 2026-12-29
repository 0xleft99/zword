// Compile with javac 17 in a fresh directory. Only these self-built classes run.
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.StringJoiner;

public final class RecordCases {
    record Empty() {}
    record Pair(int left, String right) {}
    record Numbers(long tag, float fraction, double measured, boolean valid) {}
    record Reference(Object key, int[] data) {}
    record Custom(int id) {
        public String toString() { return "custom"; }
    }
    record Adjusted(int raw) {
        // Direct REF_getField and calling the accessor yield different values.
        public int raw() { return ~raw; }
    }

    static List<Object> inputs(String type) {
        List<Object> values = new ArrayList<>();
        int[] shared = {1, 2};
        long[] bits = {0, Long.MIN_VALUE, -1, 0x7ff8000000000021L, 0xfff0000000000000L,
                       0x000000007f800000L, 0x7ff0000000000000L, 0x80000000L};
        for (int i = 0; i < 64; i++) {
            long x = bits[i % bits.length];
            String s = switch (i % 4) {
                case 0 -> null;
                case 1 -> "";
                case 2 -> new String("middle");
                default -> "\u2603\n\"";
            };
            Object value = switch (type) {
                case "RecordCases$Empty" -> new Empty();
                case "RecordCases$Pair" -> new Pair(i % 7 - 3, s);
                case "RecordCases$Numbers" -> new Numbers(x, Float.intBitsToFloat((int) x),
                                                          Double.longBitsToDouble(x), i % 3 == 1);
                case "RecordCases$Reference" -> new Reference(s, i % 3 == 0 ? shared :
                                                               (i % 3 == 1 ? null : shared.clone()));
                case "RecordCases$Custom" -> new Custom((int) x);
                case "RecordCases$Adjusted" -> new Adjusted(i % 13);
                default -> throw new AssertionError(type);
            };
            values.add(value);
        }
        return values;
    }

    static boolean equal(Object left, Object right, List<Field> fields) throws Exception {
        if (!left.getClass().isInstance(right)) return false;
        for (Field f : fields) {
            if (!Objects.equals(f.get(left), f.get(right))) return false;
        }
        return true;
    }

    public static void main(String[] args) throws Exception {
        long equals = 0, hashes = 0, texts = 0;
        for (String plan : Files.readAllLines(Path.of(args[0]))) {
            String[] parts = plan.split("\t", -1);
            List<Object> values = inputs(parts[0]);
            List<Object> others = new ArrayList<>(values);
            others.add(null);
            others.add("different type");
            Class<?> host = values.get(0).getClass();
            List<Field> fields = new ArrayList<>();
            if (!parts[2].isEmpty()) {
                for (String component : parts[2].split(";")) fields.add(host.getDeclaredField(component));
            }
            for (Object v : values) {
                switch (parts[1]) {
                    case "record_equals" -> {
                        for (Object other : others) {
                            if (v.equals(other) != equal(v, other, fields)) throw new AssertionError(plan);
                            equals++;
                        }
                    }
                    case "record_hash_code" -> {
                        int hash = 0;
                        for (Field f : fields) hash = 31 * hash + Objects.hashCode(f.get(v));
                        if (v.hashCode() != hash) throw new AssertionError(plan);
                        hashes++;
                    }
                    case "record_to_string" -> {
                        StringJoiner text = new StringJoiner(", ", host.getSimpleName() + "[", "]");
                        for (Field f : fields) text.add(f.getName() + "=" + f.get(v));
                        if (!v.toString().equals(text.toString())) throw new AssertionError(plan);
                        texts++;
                    }
                    default -> throw new AssertionError(plan);
                }
            }
        }
        System.out.println(equals + " " + hashes + " " + texts);
    }
}
