# Third-party dependencies

## Runtime

None.

## Development

| Package | Version | License | Purpose         |
| ------- | ------- | ------- | --------------- |
| pytest  | >=9.2   | MIT     | test runner     |
| ruff    | >=0.17  | MIT     | lint and format |

## Optional Extras

| Package         | Extra    | Version | License           | Purpose                     |
| --------------- | -------- | ------- | ----------------- | --------------------------- |
| psycopg[binary] | postgres | >=3.2   | LGPL-3.0-or-later | PostgreSQL ledger adapter   |
| pymysql         | mysql    | >=1.1   | MIT               | MySQL ledger adapter        |
| pymongo         | mongo    | >=4.10  | Apache-2.0        | MongoDB ledger adapter       |
| neo4j           | neo4j    | >=5.27  | Apache-2.0        | Neo4j graph projection store |

A new runtime dependency requires a row here in the same change.
