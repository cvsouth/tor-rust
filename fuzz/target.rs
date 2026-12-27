//! Has libFuzzer look for inputs that one of the targets of `tor_rust::fuzzing` cannot deal with.
//! `TARGET` is the name of the target, and the directory is where the fuzzer keeps the inputs that
//! it has found to be useful:
//!
//! ```text
//! mkdir -p fuzz/corpus/relay_cells
//! TARGET=relay_cells cargo +nightly fuzz run target fuzz/corpus/relay_cells
//! ```

#![no_main]

use std::path::Path;
use std::sync::LazyLock;
use std::{env, fs, process};

use libfuzzer_sys::fuzz_target;
use tor_rust::fuzzing::{Target, targets};

static TARGET: LazyLock<&Target> = LazyLock::new(|| {
    let name = env::var("TARGET").unwrap_or_default();
    targets().find(|target| target.name == name).unwrap_or_else(|| {
        let names: Vec<_> = targets().map(|target| target.name).collect();
        eprintln!("TARGET must be one of these: {}", names.join(" "));
        process::exit(2);
    })
});

/// Puts the seeds into the first directory of the command line.
fn add_seeds() {
    if let Some(corpus) = env::args().skip(1).find(|arg| Path::new(arg).is_dir()) {
        for (i, seed) in (TARGET.seeds)().iter().enumerate() {
            fs::write(Path::new(&corpus).join(format!("seed-{i}")), seed).expect("the directory can be written to");
        }
    }
}

fuzz_target!(init: add_seeds(), |input: &[u8]| {
    (TARGET.run)(input);
});
