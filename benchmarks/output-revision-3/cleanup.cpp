#include <cstdio>
struct Clean { int n; ~Clean() { std::putchar(n); } };
__declspec(noinline) int worker(int i) {
    Clean c{66};
    if(i!=3) throw i;
    return i+1;
}
__declspec(noinline) int protected_call(int i) {
    Clean c{65};
    return worker(i);
}
__declspec(dllexport) __declspec(noinline) int typed_catch(int i) {
    try { return protected_call(i) + 1; }
    catch (int value) { return value + 17; }
    catch (...) { return -1; }
}
int main(int n, char**) {
    try { return protected_call(n); }
    catch (...) { return 0; }
}
