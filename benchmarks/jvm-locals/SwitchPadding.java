// Local input for the class-file version boundary. Compile with --release 8.
public final class SwitchPadding {
    static int dense(int x) {
        switch (x) {
        case -2: return 11;
        case -1: return -23;
        case 0: return 27;
        case 1: return 99;
        default: return -85;
        }
    }

    static int sparse(int x) {
        switch (x) {
        case -257: return 12;
        case 23: return 13;
        case 256: return -79;
        default: return -63;
        }
    }

    public static void main(String[] args) {
        for (int i = -260; i <= 260; i++) {
            System.out.println(dense(i));
            System.out.println(sparse(i));
        }
    }
}
