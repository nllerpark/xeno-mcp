# Deploy your own XENO instance

XENO defaults to a single-owner deployment on infrastructure you control. Any operator-selected domain or static mirror may serve the installation and documentation assets. Owner enrollment, passkeys, recovery codes, connection credentials, OAuth grants, and MCP operations belong to your deployment. Installing or running XENO requires neither a XENO-operated installer Worker nor a shared OAuth app, account database, or runtime service. The static site is independently publishable and has no deployment credentials or enrollment API.

Two hosts are implemented. Cloudflare Workers with `XenoLedgerDO` SQLite storage and the Node.js SQLite reference host share the portable core. See [host contracts](HOST_CONTRACTS.md) for platform-specific assumptions and candidate platforms. Public Node HTTPS ingress and additional host implementations require separate acceptance.

See the [hosting examples](../examples/hosting/README.md) for Cloudflare, Node, container packaging and operator-managed VM references for AWS, OCI and GCP. The [API examples](../examples/api/README.md) describe separate upstream integrations.

## Canonical addresses

Use the [domain planner and migration checklist](DOMAINS.md) for either host. On an existing instance first pin the unchanged legacy settings with no target. A custom-domain binding alone cannot switch the issuer, RP ID or MCP resource. Use the same ledger and storage key throughout.

## Cloudflare account you control

Cloudflare's [official Deploy to Cloudflare flow](https://developers.cloudflare.com/workers/platform/deploy-buttons/) clones a public GitHub or GitLab repository into the user's account, uses Workers Builds to deploy it, provisions supported resources including Durable Objects, and prompts for documented Wrangler variables and secrets. Private repositories cannot serve as shared deploy-button sources. Pages and multiple Worker applications in one deployment are outside this button's supported scope. The repository's root config targets the main MCP Worker only and declares the SQLite Durable Object migration. It includes no tenant-specific resource IDs.

Once a reviewed source revision is publicly available, a repository owner may add the official button using the public repository URL:

```markdown
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/<owner>/<public-repository>)
```

The official flow is documented here; its end-to-end deployment and setup-page handling for XENO still require a live test on a published revision. For a private checkout, use Wrangler with your own official Cloudflare authentication. Cloudflare manages the provisioning and authorization for its own account. XENO never asks for a Cloudflare API token for the default flow. See [Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/) and [Deploy button binding configuration](https://developers.cloudflare.com/workers/platform/deploy-buttons/).

### Fresh instance

1. In your private terminal, run `node scripts/generate-install-secrets.mjs` from your copy of this repository. It creates a mode-0700 `.xeno-install` directory with mode-0600 `secrets.json` and `operator-tokens.json` files. The values include three independently generated 32-byte random values, an AES storage key, a one-time bootstrap token and a one-time deployment reset token. The host receives the key and the SHA-256 token hashes. Keep the raw reset token securely offline and discard the bootstrap token after enrollment. Generate separate secrets for every instance.
2. In Cloudflare's official flow, choose the intended account and unused Worker name. Set `XENO_PUBLIC_ORIGIN` to the exact HTTPS origin the Worker will use, without a trailing slash. Set `XENO_OWNER_MODE=independent`. Provide `XENO_STORAGE_KEY`, `XENO_BOOTSTRAP_TOKEN_HASH` and `XENO_ADMIN_RESET_TOKEN_HASH` as secret values via the deployment form or Worker dashboard. The root `.dev.vars.example` lists the three secret names with empty values. If required fields cannot be supplied during first deployment, set the secrets and correct origin in the Worker settings before enrollment. A fresh deployment without the secrets cannot enroll an owner.
3. For a checkout using Wrangler, install dependencies (`npm ci`), build (`npm run build`), and authenticate with `npx wrangler login`. Copy `wrangler.jsonc` to `wrangler.live.jsonc`, set the exact name and origin, review account, namespace and migration settings with `npx wrangler deploy --config wrangler.live.jsonc --dry-run`, then use `npx wrangler deploy --config wrangler.live.jsonc`. Provision the three secrets using `npx wrangler secret put <NAME> --config wrangler.live.jsonc`, pasting each value privately at the prompt. There is no automatic secret upload or user enrollment in the repository's deploy command.
4. Check `https://<your-worker-origin>/health` for `ownerMode`/enrollment state. Before enrollment, `enrolled` must be `false`. Visit your exact origin's `/admin/enroll` in a browser. Submit the bootstrap token in the protected password form. The server checks the current configured hash, single-use ledger and same-origin/CSRF rules and binds an independent owner. Keep the one-time recovery code securely offline, continue to `/admin`, and register a passkey. `/admin` starts with an empty service registry. The raw bootstrap token should be discarded after enrollment. Unauthorized re-enrollment is rejected.
5. Import services from your dashboard and connect MCP clients to `<your-origin>/mcp`. Each new service and downstream grant needs explicit owner approval.

To recover an interrupted first enrollment before an owner is bound, generate a new bootstrap token with `node scripts/generate-install-secrets.mjs --bootstrap-only <new-private-directory>` and replace only the bootstrap hash. The previous configured hash becomes invalid in the direct independent route. Preserve the storage key, especially when any encrypted data exists. After an owner is bound, use passkey or recovery-code login. For updates to an existing deployment, follow the [upgrade procedure](RELEASE_AND_PROVIDER_SETUP.md) and preserve the owner mode, exact origin, secret bindings, namespace and migration history. An update is not a new installation.

## Node.js and SQLite reference host

From a trusted checkout, use Node.js 22.13 or later:

```sh
npm ci
npm run build
npm run setup:local -- --origin http://127.0.0.1:8787
npm run start:node
```

The setup helper creates a new mode-0600 `.env.local`, refuses to overwrite it, supplies `XENO_OWNER_MODE=independent`, generates the key and both token hashes, and saves the raw tokens to a separate mode-0600 operator file. It generates neither a pre-enrolled administrator nor provider credentials. Visit `http://127.0.0.1:8787/admin/enroll` and follow the same owner enrollment procedure. `npm run setup:local -- --rotate-bootstrap` preserves the existing storage key and other configuration during pre-enrollment recovery. The durable SQLite file and secrets belong to the operator. Keep them persistent and protected, and use the optional independently persisted rollback witness as described in [host contracts](HOST_CONTRACTS.md#monotonic-rollback-witness).

For legacy Node configuration without an explicit owner mode, the CLI retains `auto`. Existing Zotero-bound owners keep their established login and identity. A new independent setup requires no Zotero registration. The reference host listens on loopback by default; an Internet-facing origin requires the operator to validate HTTPS termination, Host forwarding, persistence and ingress policy separately.

## Static website and optional legacy installer

Publish the full contents of `public/` as the static site on a domain or mirror you control, optionally alongside rendered documentation. Preserve the relative paths so the landing page can load its styles and icons and link to the policy wizard and its script. There is no DNS change or site publication step in the installation scripts. The official deploy-button link can be added after publication and verification of a suitable public source revision.

The old installer implementations remain optional for operators with an existing workflow, including the loopback `npm run install:local` and operator-owned HTTPS installer Worker. They require their own Cloudflare authorization, exact target verification, and one-use handoff controls. They have independent deployment configuration and must not be treated as a central enrollment service. See [legacy installer templates](../templates/deploy-to-cloudflare/README.md#optional-legacy-installer). Historical phase documentation describes the installer-specific prerequisites at the time of those phases.

See [canonical domains and signed releases](RELEASE_AND_PROVIDER_SETUP.md) for origin routing, safe domain changes, token migration, offline packages, and host-specific update operations.
