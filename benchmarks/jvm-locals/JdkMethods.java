// Local JDK 17 benchmark only. Read descriptors and Code without loading a class.
import com.sun.tools.classfile.Attribute;
import com.sun.tools.classfile.ClassFile;
import com.sun.tools.classfile.Code_attribute;
import com.sun.tools.classfile.Field;
import com.sun.tools.classfile.Instruction;
import com.sun.tools.classfile.Method;
import com.sun.tools.classfile.Opcode;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.DataOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class JdkMethods {
    static void field(DataOutputStream out, ClassFile cls, int[] offsets, int index) throws Exception {
        String value = cls.constant_pool.getUTF8Value(index);
        out.writeInt(index);
        out.writeInt(offsets[index] + 3);
        out.writeInt(cls.constant_pool.get(index).byteLength() - 3);
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    record Table(int fallback, int[] keys, int[] offsets) {}

    // Use the JDK's visitor to obtain decoded pairs independently of Zword.
    static final class Switches implements Instruction.KindVisitor<Table, Void> {
        public Table visitLookupSwitch(Instruction i, int other, int count, int[] keys,
                                       int[] targets, Void v) {
            if (keys.length != count || targets.length != count) throw new AssertionError();
            return new Table(other, keys, targets);
        }
        public Table visitTableSwitch(Instruction i, int other, int low, int high,
                                      int[] targets, Void v) {
            if (high - low + 1 != targets.length) throw new AssertionError();
            int[] keys = new int[targets.length];
            Arrays.setAll(keys, index -> low + index);
            return new Table(other, keys, targets);
        }
        public Table visitNoOperands(Instruction i, Void v) { throw new AssertionError(); }
        public Table visitArrayType(Instruction i, Instruction.TypeKind k, Void v) { throw new AssertionError(); }
        public Table visitBranch(Instruction i, int d, Void v) { throw new AssertionError(); }
        public Table visitConstantPoolRef(Instruction i, int k, Void v) { throw new AssertionError(); }
        public Table visitConstantPoolRefAndValue(Instruction i, int k, int n, Void v) { throw new AssertionError(); }
        public Table visitLocal(Instruction i, int k, Void v) { throw new AssertionError(); }
        public Table visitLocalAndValue(Instruction i, int k, int n, Void v) { throw new AssertionError(); }
        public Table visitValue(Instruction i, int n, Void v) { throw new AssertionError(); }
        public Table visitUnknown(Instruction i, Void v) { throw new AssertionError(); }
    }

    static void writeClass(DataOutputStream out, DataOutputStream switches,
                           DataOutputStream handlers, byte[] bytes) throws Exception {
        ClassFile cls = ClassFile.read(new ByteArrayInputStream(bytes));
        int[] offsets = new int[cls.constant_pool.size()];
        int offset = 10;
        for (int i = 1; i < offsets.length; i += cls.constant_pool.get(i).size()) {
            offsets[i] = offset;
            offset += cls.constant_pool.get(i).byteLength();
        }
        if (offset != 8 + cls.constant_pool.byteLength()) throw new IOException("Bad pool range");
        offset += 8 + cls.interfaces.length * 2 + 2;
        for (Field f : cls.fields) offset += f.byteLength();
        offset += 2;
        boolean hasTable = false;
        for (int index = 0; index < cls.methods.length; index++) {
            Method m = cls.methods[index];
            out.writeInt(offset);
            field(out, cls, offsets, m.name_index);
            field(out, cls, offsets, m.descriptor.index);
            int attributeStart = offset + 8;
            Code_attribute code = null;
            for (Attribute a : m.attributes) {
                if (a instanceof Code_attribute body) {
                    code = body;
                    break;
                }
                attributeStart += a.byteLength();
            }
            offset += m.byteLength();
            if (handlers != null) {
                handlers.writeInt(code == null ? 0 : code.exception_table.length);
                if (code != null) {
                    for (Code_attribute.Exception_data row : code.exception_table) {
                        handlers.writeInt(row.start_pc);
                        handlers.writeInt(row.end_pc);
                        handlers.writeInt(row.handler_pc);
                        handlers.writeInt(row.catch_type);
                        if (row.catch_type != 0) {
                            int name = cls.constant_pool.getClassInfo(row.catch_type).name_index;
                            field(handlers, cls, offsets, name);
                        }
                    }
                }
            }
            if (code == null) {
                if ((m.access_flags.flags & (0x0100 | 0x0400)) == 0)
                    throw new IOException("Missing body on a concrete method");
                out.writeInt(0);
                out.writeInt(0);
                continue;
            }
            int start = attributeStart + 6 + 8;
            if (code.code_length == 0 || !Arrays.equals(bytes, start, start + code.code_length,
                    code.code, 0, code.code_length)) throw new IOException("Bad Code range");
            out.writeInt(start);
            out.writeInt(code.code_length);
            out.write(code.code);
            int pc = 0;
            for (Instruction instruction : code.getInstructions()) {
                int size = instruction.length();
                if (instruction.getPC() != pc || size <= 0 || size > 65535)
                    throw new IOException("Bad instruction range");
                out.writeShort(size);
                if (switches != null && (instruction.getOpcode() == Opcode.TABLESWITCH
                        || instruction.getOpcode() == Opcode.LOOKUPSWITCH)) {
                    if (!hasTable) {
                        switches.writeInt(bytes.length);
                        switches.write(bytes);
                        hasTable = true;
                    }
                    Table table = instruction.accept(new Switches(), null);
                    switches.writeInt(index);
                    switches.writeInt(start);
                    switches.writeInt(code.code_length);
                    switches.writeInt(pc);
                    switches.writeInt(size);
                    switches.writeInt(pc + table.fallback());
                    switches.writeInt(table.keys().length);
                    for (int i = 0; i < table.keys().length; i++) {
                        switches.writeInt(table.keys()[i]);
                        switches.writeInt(pc + table.offsets()[i]);
                    }
                }
                pc += size;
            }
            if (pc != code.code_length) throw new IOException("Incomplete code");
        }
        if (hasTable) switches.writeInt(-1);
        if (offset + cls.attributes.byteLength() != bytes.length) throw new IOException("Bad class size");
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
        System.out.println(HexFormat.of().formatHex(hash) + " " + cls.methods.length);
    }

    public static void main(String[] args) throws Exception {
        try (ZipFile zip = new ZipFile(args[0]);
             DataOutputStream out = new DataOutputStream(new BufferedOutputStream(
                     Files.newOutputStream(Path.of(args[1]))));
             DataOutputStream switches = args.length < 3 ? null : new DataOutputStream(
                     new BufferedOutputStream(Files.newOutputStream(Path.of(args[2]))));
             DataOutputStream handlers = args.length < 4 ? null : new DataOutputStream(
                     new BufferedOutputStream(Files.newOutputStream(Path.of(args[3]))))) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                if (e.isDirectory() || !e.getName().endsWith(".class")) continue;
                try (InputStream stream = zip.getInputStream(e)) {
                    writeClass(out, switches, handlers, stream.readAllBytes());
                }
            }
            if (switches != null) switches.writeInt(0);
        }
    }
}
