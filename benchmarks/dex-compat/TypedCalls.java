package zword.calls;

import java.lang.invoke.MethodHandle;

// Compile with D8 at API 26 or higher. The erased MethodHandle entry
// returns Object regardless of the return type declared at the call site.
final class TypedCalls {
    static long narrow(MethodHandle f, long x, int y) throws Throwable {
        return (long) f.invokeExact(x, y);
    }

    static Object range(MethodHandle f, long a, double b, Object c) throws Throwable {
        return f.invoke(a, b, c);
    }

    static void consume(MethodHandle f, String value) throws Throwable {
        f.invokeExact(value);
    }
}
