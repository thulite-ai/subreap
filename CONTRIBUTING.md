# Contributing

Thanks for looking. A few rules keep this codebase the way it is.

## The rules

1. **No dependencies.** The workspace is one crate and nothing else.
   `sh scripts/check-zero-deps.sh` must pass. If you need something a crate
   would give you, write the small piece you need.
2. **Unsafe only in `src/sys.rs`**, and every `unsafe` block gets a
   `// SAFETY:` comment saying why it holds. `tests/lints.rs` reads every
   `.rs` file of the package (`src/`, `tests/`, `examples/`, `benches/`,
   `build.rs`) as code, comments and literals aside, and fails on an `unsafe`
   or a loosened `unsafe_code` lint outside `src/sys.rs`, on an `unsafe`
   there without its comment, or on a file it can't read.
3. **Fail closed.** If subreap can't tell whether something leaked (it can't
   read `/proc`, can't become a subreaper), it says so and exits 2. It never
   reports a clean run it didn't see.
4. **Say what is not covered.** A new check comes with the case it misses, in
   the README.
5. **Every change keeps `cargo fmt`, `cargo clippy -D warnings` and the tests
   clean** on Linux.

## Checks to run

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
sh scripts/check-zero-deps.sh
sh scripts/leak-scan.sh
```

`leak-scan.sh` holds generic checks only; point `SUBREAP_LEAK_EXTRA` at a
pattern file kept outside the repository to scan the tree for names of your
own.

The unsupported-platform path (every target but Linux on x86-64 and 64-bit
Arm) builds without the supervisor. Type-check it with any other installed
target, for example:

```sh
cargo clippy --target wasm32-unknown-unknown -- -D warnings
```

## The tests

`tests/live.rs` runs the real binary on real commands and reads `/proc`
itself, so it needs Linux and a `sh` with `sleep`, `head`, `tr` and GNU
`date`. Each test leaves nothing running; a failing one kills its own
leftovers.

## Licence

subreap is MIT OR Apache-2.0. By sending a change you agree it's licensed
the same way.
