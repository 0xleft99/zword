// A local Rust unwind fixture. The benchmark never executes it.
use std::{
    hint::black_box,
    panic::{catch_unwind, resume_unwind},
};

struct Release(u64);

impl Drop for Release {
    fn drop(&mut self) {
        black_box(self.0);
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn stage(n: u64) -> u64 {
    let _guard = Release(n.wrapping_add(7));
    if black_box(n) == 47 {
        panic!("unlucky");
    }
    black_box(n).wrapping_mul(5)
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn guarded(n: u64) -> u64 {
    let guard = Release(n);
    match catch_unwind(|| stage(n)) {
        Ok(z) => z,
        Err(_) => guard.0.wrapping_add(51),
    }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn nested(n: u64) -> u64 {
    let guard = Release(n);
    let value = catch_unwind(|| guarded(n) + stage(n));
    match value {
        Ok(x) => x,
        Err(e) if black_box(n) > 8 => resume_unwind(e),
        Err(_) => guard.0.wrapping_add(61),
    }
}
fn main() {
    black_box(nested(black_box(91)));
}
