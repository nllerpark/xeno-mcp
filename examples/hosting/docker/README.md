# Docker packaging of the Node host

This example packages the implemented Node host as a non-root container. A local container runtime is required to build and test it. The container runtime, volume durability and public ingress acceptance remain unverified.

From the repository root, use a fresh private configuration path and a named volume for a fresh installation:

```sh
npm ci
npm run build
npm run setup:local -- --origin http://127.0.0.1:8787 --db-path /data/xeno.sqlite --out .env.docker.local
docker build -f examples/hosting/docker/Dockerfile -t xeno-local .
docker run --name xeno-local --env-file .env.docker.local -e XENO_HOST=0.0.0.0 \
  --mount source=xeno-local-data,target=/data \
  -p 127.0.0.1:8787:8787 xeno-local
```

The Dockerfile-specific ignore list limits the context to build inputs and excludes local operator files. Preserve the named volume and environment configuration when recreating the container; the database and optional rollback witness must reside on durable storage. The operator must validate the volume's SQLite locking/durability and use an independent witness if required by the host contract. For public HTTPS, use a trusted reverse proxy and the exact public origin in configuration. The default port mapping keeps the example on loopback. [Docker volume documentation](https://docs.docker.com/engine/storage/volumes/).

Check `http://127.0.0.1:8787/health` and enroll as described in the [Node example](../node/README.md). Production hosting requires separate ingress, TLS, persistence and restart verification.
