/* MSVC x64. Build without debug info or a C runtime. */
__declspec(dllexport) __declspec(noinline) float scale(float hp, int stage) {
    float v = hp * 0.45f + 1.0f;
    if (stage == 1) return v * 27.0f;
    return v < 145.0f ? v : 145.0f;
}

__declspec(dllexport) int score(int x) {
    return x < 0 ? 0 : x * 3 + 7;
}

__declspec(dllexport) unsigned __int64 wide(unsigned __int64 x) {
    return x >> 32;
}

__declspec(dllexport) double discount(double price, double tax) {
    return (price + 13.0) * tax - 1.0;
}

__declspec(dllexport) volatile float changing = 0.875f;

__declspec(dllexport) float read_changing(float x) {
    return x * changing;
}

int _fltused;
