# KVCS Replay Kernel

Experimental Sans-I/O Rust kernel for deterministic KVCS snapshot replay.
`replay_json` accepts versioned UTF-8 JSON bytes and returns canonical state
bytes, their SHA-256 digest, and the number of hidden operations and effects.
The host supplies the commit snapshot and referenced operations; the kernel
does not read storage or perform network I/O.

The current subset supports the ordinal horizon policy and grounded
`ADD_ENTITY` and `ADD_NAME` operations in `scope:main`, including direct
cherry-picks and corrections over that subset. It does not replace the full
Python kernel. See the [replay contract in the KVCS repository](https://github.com/kvcs-labs/kvcs/tree/main/rust#replay-contract).
