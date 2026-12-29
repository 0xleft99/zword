import java.util.function.IntUnaryOperator;

// Verify category tracking through captures, calls, generic signatures
// and declarations that have no Code attribute.
public abstract class LocalForms<T extends Number> {
    public abstract T produce();
    public static native void reset();

    public int copy() {
        T local = produce();
        return local.intValue();
    }

    public static int capture(int mask) {
        IntUnaryOperator change = v -> v ^ mask;
        return change.applyAsInt(17);
    }

    public static String describe(int value) {
        return "parameter " + value;
    }
}
