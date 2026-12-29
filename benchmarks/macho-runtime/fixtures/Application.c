// Linkable without an Apple SDK. No startup code is executed.
extern unsigned rotated(void *, unsigned);
extern unsigned gauge(unsigned);

int main(int argc, char **argv) {
    (void)argv;
    return (int)gauge(rotated((void *)0, (unsigned)argc));
}
