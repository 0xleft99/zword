// Compile locally with --release 8. Separate classes keep verifier outcomes independent.
interface LocalInterface {
    default int local() { return 8; }
    static int answer() { return 42; }
}

final class StaticCall {
    static int value() { return LocalInterface.answer(); }
    public static void main(String[] args) { System.out.println(value()); }
}

final class SpecialCall implements LocalInterface {
    int value() { return LocalInterface.super.local(); }
    public static void main(String[] args) { System.out.println(new SpecialCall().value()); }
}

final class InitializerCall {
    static void resetAll() {}
    static void run() { resetAll(); }
    public static void main(String[] args) { run(); }
}

final class DynamicCall {
    static java.util.function.IntSupplier make() { return () -> 19; }
    public static void main(String[] args) { make(); }
}
