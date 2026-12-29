// Exercise SEH scope tables in a statically linked x64 runtime.
// Compile for inspection only. No exceptions need to be delivered.
#include <windows.h>
#include <stdio.h>

static volatile unsigned observed;

__declspec(noinline) unsigned update(unsigned value) {
    observed ^= value;
    if (value > 1000) RaiseException(value, 0, 0, 0);
    return observed;
}

// EDX has a real use before the exceptional path zeroes it for the import.
__declspec(noinline) unsigned update_pair(unsigned value, unsigned second) {
    observed ^= second;
    if (value > 1000) RaiseException(value, 0, 0, 0);
    return observed;
}

__declspec(noinline) unsigned handle_pair(unsigned n, unsigned second) {
    __try {
        return update_pair(n, second);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        return update(7);
    }
}

__declspec(noinline) int filter_code(unsigned code, unsigned wanted) {
    return code == wanted ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

__declspec(noinline) unsigned handle_code(unsigned n, unsigned wanted) {
    __try {
        return update(n);
    } __except(filter_code(GetExceptionCode(), wanted)) {
        observed += 37;
        return update(19);
    }
}

__declspec(noinline) unsigned handle_any(unsigned n) {
    __try {
        return update(n);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        observed += 11;
        return update(7);
    }
}

__declspec(noinline) unsigned on_exit(unsigned n) {
    __try {
        observed = update(n);
    } __finally {
        observed += 9;
    }
    return observed;
}

// Each arm has a distinct side effect. Keep the string references in
// the exception-only code, outside the ordinary entry's SSA namespace.
__declspec(noinline) unsigned handle_choice(unsigned n) {
    __try {
        return update(n);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        switch (observed) {
        case 0: observed += 17; return (unsigned)puts("violet");
        case 1: observed |= 33; return (unsigned)puts("amber");
        case 2: observed ^= 51; return (unsigned)puts("magenta");
        case 3: observed -= 74; return (unsigned)puts("green");
        case 4: observed *= 13; return (unsigned)puts("yellow");
        case 5: observed <<= 2; return (unsigned)puts("orange");
        default: return (unsigned)puts("unlisted");
        }
    }
}

int main(int argc, char **argv) {
    (void)argv;
    return (int)(handle_code(argc, 1004) + handle_any(argc) + on_exit(argc)
        + handle_choice(argc) + handle_pair(argc, 27));
}
