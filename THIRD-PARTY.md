# Third-party dependencies

## Runtime

The Python package has no required runtime dependencies. The experimental Rust
kernel and optional bindings have the following direct dependencies (full resolution
in `rust/Cargo.lock`):

| Package      | Version | License           | Purpose                      |
| ------------ | ------- | ----------------- | ---------------------------- |
| serde        | 1.0     | MIT OR Apache-2.0 | Decode replay input          |
| serde_json   | 1.0     | MIT OR Apache-2.0 | JSON decoding and encoding   |
| sha2         | 0.10    | MIT OR Apache-2.0 | Evidence and state SHA-256   |
| wasm-bindgen | 0.2.130 | MIT OR Apache-2.0 | JavaScript bindings for WASM |
| pyo3         | 0.30.1  | MIT OR Apache-2.0 | Optional CPython binding     |
| rusqlite     | 0.43    | MIT               | Embedded SQLite repository   |
| SQLite       | bundled | Public domain     | Embedded ledger storage      |
| napi         | 3       | MIT               | Embedded Node-API binding    |
| napi-derive  | 3       | MIT               | Node-API binding macros      |

## Development

| Package          | Version | License           | Purpose                              |
| ---------------- | ------- | ----------------- | ------------------------------------ |
| pytest           | >=9.2   | MIT               | test runner                          |
| ruff             | >=0.17  | MIT               | lint and format                      |
| wasm-bindgen-cli | 0.2.130 | MIT OR Apache-2.0 | Generate ESM glue and types for WASM |
| maturin          | 1.10.2  | MIT OR Apache-2.0 | Build the optional CPython wheel     |
| napi-build       | 2       | MIT               | Configure the Node-API addon build   |

## Optional Extras

| Package         | Extra    | Version | License           | Purpose                      |
| --------------- | -------- | ------- | ----------------- | ---------------------------- |
| psycopg[binary] | postgres | >=3.2   | LGPL-3.0-or-later | PostgreSQL ledger adapter    |
| pymysql         | mysql    | >=1.1   | MIT               | MySQL ledger adapter         |
| pymongo         | mongo    | >=4.10  | Apache-2.0        | MongoDB ledger adapter       |
| neo4j           | neo4j    | >=5.27  | Apache-2.0        | Neo4j graph projection store |

A new runtime dependency requires a row here in the same change.
