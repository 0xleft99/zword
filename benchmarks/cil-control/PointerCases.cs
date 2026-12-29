// All pointers target these local arithmetic functions. Only the compiler
// output is executed. Malformed controls are generated separately.
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

public static unsafe class PointerCases
{
    static int last;
    static delegate* managed<int, int> stored;

    static int Add(int x) => x + 17;
    static int Combine(int x, int y) => 3 * x - y;
    static void Write(int x) => last = 5 * x;
    static int Zero() => 27;
    static ref int Alias(ref int x) => ref x;
    static int Apply(delegate* managed<int, int> f, int x) => f(x);
    static delegate* managed<int, int> Select() => &Add;

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    static int CdeclTarget(int x) => x - 8;
    [UnmanagedCallersOnly]
    static int PlatformTarget(int x) => 2 * x;

    static int Invoke(int x) {
        delegate* managed<int, int> f = &Add;
        return f(x);
    }
    static int InvokeTwo(int x) {
        delegate* managed<int, int, int> f = &Combine;
        return f(x, 7);
    }
    static int InvokeVoid(int x) {
        delegate* managed<int, void> f = &Write;
        f(x);
        return last;
    }
    static int InvokeZero(int x) {
        delegate* managed<int> f = &Zero;
        return x - f();
    }
    static int InvokeByRef(int x) {
        delegate* managed<ref int, ref int> f = &Alias;
        return f(ref x);
    }
    static int InvokeNested(int x) {
        delegate* managed<delegate* managed<int, int>, int, int> f = &Apply;
        return f(&Add, x);
    }
    static int InvokeReturned(int x) {
        delegate* managed<delegate* managed<int, int>> f = &Select;
        return f()(x);
    }
    static int InvokeField(int x) {
        stored = &Add;
        return stored(x + 1);
    }
    static int InvokeCdecl(int x) {
        delegate* unmanaged[Cdecl]<int, int> f = &CdeclTarget;
        return f(x);
    }
    static int InvokePlatform(int x) {
        delegate* unmanaged<int, int> f = &PlatformTarget;
        return f(x);
    }
    static int Typed(int x) {
        TypedReference r = __makeref(x);
        return __refvalue(r, int);
    }
    static Type TypedType(int x) {
        TypedReference r = __makeref(x);
        return __reftype(r);
    }

    public static void Main() {
        for (int x = -128; x < 128; ++x) {
            Console.WriteLine(string.Join(",", new int[] {x,
                Invoke(x), InvokeTwo(x), InvokeVoid(x), InvokeZero(x), InvokeByRef(x),
                InvokeNested(x), InvokeReturned(x), InvokeField(x), InvokeCdecl(x), InvokePlatform(x),
                Typed(x), TypedType(x) == typeof(int) ? 1 : 0}));
        }
    }
}
