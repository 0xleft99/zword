//! In-process timing helper. The Python driver copies the existing modules
//! into a temporary directory and links the workspace's locked serde build.
mod jvm;
mod jvm_dynamic;
mod jvm_ops;
mod jvm_pseudocode;

use std::{env, fs, hint::black_box, time::Instant};

fn main() {
    let mut args = env::args_os().skip(1);
    let pairs: usize = args.next().unwrap().to_str().unwrap().parse().unwrap();
    let bytes: Vec<_> = args.map(|p| fs::read(p).unwrap()).collect();
    let classes: Vec<_> = bytes
        .iter()
        .map(|b| jvm::IndexedClass::parse(b).unwrap())
        .collect();
    let mut methods = Vec::new();
    let mut absent = 0;
    for (data, class) in bytes.iter().zip(&classes) {
        for index in 0..class.method_count() {
            let input = class
                .pseudocode_input(index, 16384, jvm::PseudocodeProfile::V3)
                .unwrap();
            if input.method.code.is_none() {
                assert_ne!(input.method.access_flags & 0x0500, 0);
                absent += 1;
            } else {
                methods.push((data.as_slice(), input));
            }
        }
    }
    let mut rows = 0;
    for (data, input) in &methods {
        let old = jvm_pseudocode::render(data, input, jvm::PseudocodeProfile::V2);
        let new = jvm_pseudocode::render(data, input, jvm::PseudocodeProfile::V3);
        assert_eq!(old.status, "complete");
        assert_eq!(new.status, old.status);
        assert_eq!(new.diagnostics, old.diagnostics);
        assert_eq!(new.lines.len(), old.lines.len());
        for (a, b) in old.lines.iter().zip(&new.lines) {
            assert_eq!((a.offset, &a.text), (b.offset, &b.text));
        }
        rows += old.lines.len();
    }
    println!("{} {absent} {rows}", methods.len());
    for i in 0..pairs {
        for check in [i % 2 == 1, i % 2 == 0] {
            let start = Instant::now();
            let mut count = 0;
            for (data, input) in &methods {
                let output = black_box(jvm_pseudocode::render(
                    data,
                    input,
                    if black_box(check) {
                        jvm::PseudocodeProfile::V3
                    } else {
                        jvm::PseudocodeProfile::V2
                    },
                ));
                count += output.lines.len();
            }
            let elapsed = start.elapsed().as_nanos();
            assert_eq!(count, rows);
            println!("{i} {} {elapsed}", u8::from(check));
        }
    }
}
