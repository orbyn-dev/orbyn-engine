# orbyn-keyservice-server

The key service's store, on its own Postgres database: migrations, two roles (an
owner, and a runtime role with no `UPDATE`, `DELETE` or `TRUNCATE` on the
append-only tables), the transparency log and the two maps, head building
without signing, head publication (`published_heads`, `head_cosignatures`,
`publish`), and snapshot-consistent public log query reads (`public`). The
database is separate from the record server's.
