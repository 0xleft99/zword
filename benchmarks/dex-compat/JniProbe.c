// SPDX-License-Identifier: Apache-2.0
// Freestanding ABI fixtures. The test only inspects the shared objects.
typedef void *ref;
typedef int i32;
typedef long long i64;
#define API __attribute__((visibility("default")))
#define JNI(name) Java_zword_fixture_JniProbe_##name

API i32 JNI(mix)(ref env, ref type, i32 x, i32 y) { return (x * 3) ^ y; }
API i32 JNI(read_1name)(ref env, ref type, ref s, i64 n, ref dst) { return (i32)n; }
API i32 JNI(select__I)(ref env, ref type, i32 x) { return x + 11; }
API i32 JNI(select__J)(ref env, ref type, i64 x) { return (i32)(x >> 32); }
API i32 JNI(pick___3Ljava_lang_String_2)(ref env, ref type, ref a) { return a != 0; }
API i32 JNI(pick___3_3B)(ref env, ref type, ref b) { return b == 0; }
API ref JNI(copy)(ref env, ref self, ref a, ref b, ref c, ref d, ref e, ref f) { return 0; }
API ref JNI(label)(ref env, ref type, ref s) { return s; }
API void JNI(touch)(ref env, ref type, i32 n) { }

#ifdef WITH_AMBIGUOUS_SHORT
API i32 JNI(select)(ref env, ref type, i32 x) { return x; }
#endif
