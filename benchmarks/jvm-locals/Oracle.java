import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;

public final class Oracle {
    public static void main(String[] args) throws Exception {
        DataInputStream in = new DataInputStream(new BufferedInputStream(System.in));
        DataOutputStream out = new DataOutputStream(new BufferedOutputStream(System.out));
        int n = in.readInt();
        for (int i = 0; i < n; i++) {
            int x = in.readInt(), y = in.readInt();
            out.writeInt(LocalPaths.choose(x, y));
            out.writeInt(LocalPaths.run(x, y));
            out.writeInt(LocalPaths.dense(x, y));
            out.writeInt(LocalPaths.sparse(x, y));
            out.writeInt(LocalPaths.guarded(x, y));
            out.writeLong(LocalPaths.pair(((long)x << 32) ^ y, y));
            out.writeDouble(LocalPaths.fraction(x / 16.0, y / 32.0));
            int[] pair = {x, y};
            out.writeInt(LocalPaths.array(pair, x));
            out.writeInt(pair[0]);
            out.writeInt(pair[1]);
        }
        out.flush();
    }
}
