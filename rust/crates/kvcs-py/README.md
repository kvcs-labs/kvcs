# KVCS CPython Binding

Experimental PyO3 binding for `kvcs-kernel`. It exposes byte-preserving replay
through the optional `kvcs-native` Python wheel. The base `kvcs` Python
package does not depend on the extension; applications opt in through
`kvcs_core.native.replay_json`.

This crate is Rust source, not a Python wheel. See the
[CPython build instructions](https://github.com/kvcs-labs/kvcs/tree/main/rust#optional-cpython-binding).
