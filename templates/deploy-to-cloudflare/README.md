# Cloudflare Workers deployment

Use the [direct self-hosting guide](../../docs/SELF_HOSTING.md) for new installations. The repository root is the official deployment entry point and `wrangler.template.jsonc` is an equivalent nested configuration for manual use. A single Worker with the `XenoLedgerDO` SQLite namespace, independent ownership, and three operator-generated secrets is sufficient. No Cloudflare Access, separate installer, shared OAuth client, or Zotero enrollment is required. The deploy button requires a public GitHub/GitLab repository, supported resource provisioning, and an operator account. A live XENO button installation remains to be verified once the source is public. See [Cloudflare Deploy to Cloudflare documentation](https://developers.cloudflare.com/workers/platform/deploy-buttons/).

For a verified public fork, the official button format is:

```markdown
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/<YOUR_GITHUB_USER>/<YOUR_FORK_REPO>)
```

Set the exact Worker HTTPS origin, generate secrets with `node scripts/generate-install-secrets.mjs`, and provide `XENO_STORAGE_KEY`, `XENO_BOOTSTRAP_TOKEN_HASH` and `XENO_ADMIN_RESET_TOKEN_HASH` through the official secret configuration. Complete `/admin/enroll` on your own Worker. For an existing deployment, preserve the existing namespace, migration tag, secret values and owner mode. Follow the [upgrade guide](../../docs/RELEASE_AND_PROVIDER_SETUP.md).

## Optional legacy installer

The legacy [`wrangler.installer.jsonc`](./wrangler.installer.jsonc) deploys a separate operator-owned HTTPS installer using `src/hosts/cloudflare/installer-worker.ts`. The loopback installer (`npm run build`, then `npm run install:local`) and historical [local preview](legacy-preview/index.html) also remain available. These are optional operator tools and have their own account, origin, authorization and handoff prerequisites.

Provision a distinct random `XENO_INSTALLER_COOKIE_KEY`, configure the exact installer/target origins and account pinning or verified portable discovery, and use your own scoped Cloudflare authorization according to the relevant installer mode. Never reuse Wrangler's first-party OAuth client ID. Availability of Cloudflare custom management OAuth client registration and requested scopes depends on the operator's account. The legacy installer is not part of the official root deployment. See the [Phase 18 audit](../../docs/PHASE18_LIVE_OAUTH_REPAIR_AND_SECURITY_AUDIT.md), [Phase 20 owner and portable deployment report](../../docs/PHASE20_INDEPENDENT_OWNER_AND_PORTABLE_DEPLOY.md) and actual installer configuration for its constraints and pre-handoff checks.
