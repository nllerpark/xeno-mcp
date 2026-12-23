# Node SQLite host

With Node 22.13 or later, from a trusted checkout:

```sh
npm ci
npm run build
npm run setup:local -- --origin http://127.0.0.1:8787 --db-path .xeno-data/xeno.sqlite
npm run start:node
```

The setup script creates private, independently generated enrollment and reset tokens and storage-key configuration. Keep the database directory, storage key and operator token files private and durable. Enroll at the loopback `/admin/enroll` and verify `/health`. For public use, configure exact canonical HTTPS origins, a trusted TLS reverse proxy with correct Host forwarding, a single server process and a durable local filesystem; see [Node setup](../../../docs/SELF_HOSTING.md#nodejs-and-sqlite-reference-host). Use an owned service manager and preserve the DB and secrets on restart or upgrade. The real Node HTTP/SQLite tests and pinned TLS transport tests exercise the host locally.
