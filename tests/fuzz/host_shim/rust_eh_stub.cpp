// The unwinder personality a panic=abort Rust archive still names when it is
// built with RUST_FUZZ_FLAGS. For harnesses without another stub TU for it.
extern "C" void rust_eh_personality() {}
