# KVCS WebAssembly Binding

Experimental JavaScript-facing WebAssembly binding for `kvcs-kernel`.
The binding keeps snapshots and canonical state as bytes and exposes the
state hash, hidden operation count, and content-free kernel error codes.

This crate is Rust source, not an npm package or prebuilt `.wasm` module.
See the [WASM build and host instructions](https://github.com/kvcs-labs/kvcs/tree/main/rust#wasm-binding).
