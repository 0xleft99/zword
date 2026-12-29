// Run compiler-produced prefixes against ordinary .NET 8 implementations.
// Keep inputs and results bounded so that the arithmetic also fits Int32.
using System;

public interface IOperation
{
    static abstract int Change(int value);
    static abstract int Pair<T>(int value, T other);
    static abstract void Set(int value);
}

public struct First : IOperation
{
    public static int Value;
    public static int Change(int value) => 3 * value + 9;
    public static int Pair<T>(int value, T other) => value + 1;
    public static void Set(int value) => Value = value + 2;
}

public struct Second : IOperation
{
    public static int Value;
    public static int Change(int value) => 2 * value - 13;
    public static int Pair<T>(int value, T other) => value - 1;
    public static void Set(int value) => Value = value - 2;
}

public sealed class PrefixCases
{
    private volatile int number;
    private static volatile int total;

    public static int Apply<T>(int value) where T : IOperation => T.Change(value);
    public static int Pair<T>(int value) where T : IOperation => T.Pair(value, 3);
    public static void Set<T>(int value) where T : IOperation => T.Set(value);
    public static Func<int, int> Pointer<T>() where T : IOperation => T.Change;
    public static ref readonly T ArrayAddress<T>(T[] array, int index) => ref array[index];
    public int Instance(int value) { number = value; return number; }
    public static int Global(int value) { total = value; return total; }

    public static void Main()
    {
        var owner = new PrefixCases();
        var array = new int[1];
        var f = Pointer<First>();
        var g = Pointer<Second>();
        for (int i = -128; i <= 127; i++)
        {
            array[0] = i;
            Set<First>(i);
            Set<Second>(i);
            int[] results = { i, Apply<First>(i), Apply<Second>(i), Pair<First>(i), Pair<Second>(i),
                First.Value, Second.Value, f(i), g(i), ArrayAddress(array, 0), owner.Instance(i), Global(i) };
            Console.WriteLine(string.Join(",", results));
        }
    }
}
