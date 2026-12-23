# Server default icon

Replace [public/xeno.svg](../public/xeno.svg) with the public logo for your XENO installation. Use a UTF-8 SVG with a positive viewport up to 4096 × 4096 and a file size of at most 64 KiB. Export vector shapes with presentation attributes and local gradients, and convert lettering to paths. Keep the artwork self-contained. The build rejects linked resources, embedded images, scripts, event handlers, stylesheets, animations, and DOCTYPE declarations.

From the project root, install build dependencies with `npm ci` in a source checkout or `npm install --include=dev` in an extracted npm package. Apply the logo to your installation as follows.

- **Node or local installer.** Run `npm run build` and restart the Node service or local installer. Rebuild the image for Docker installations.
- **Cloudflare Workers.** Redeploy with your existing Worker settings. The root Wrangler configuration and both bundled templates generate the icons before bundling. With an older copy of a Wrangler config, run `npm run build` from the project root before deploying. For a managed Workers Builds project, set its build command to `npm run branding:generate`. [Self-hosting](SELF_HOSTING.md) · [Workers Builds configuration](https://developers.cloudflare.com/workers/ci-cd/builds/configuration/)
- **Static pages.** Run `npm run branding:generate` and publish the refreshed public files. Configure your static host to revalidate the favicon and Apple touch icon URLs.

The build creates `favicon.svg`, `apple-touch-icon.png` (180 × 180), `favicon.ico` (16 × 16, 32 × 32, and 48 × 48), and the embedded assets used by the hosts and installers. Run `npm run branding:check` to check that the generated assets match the source.

MCP clients that negotiate protocol version 2025-11-25 or later receive revisioned PNG and SVG URLs on the configured HTTPS MCP origin. On HTTP loopback they receive an inline PNG. Icon display and refresh timing depend on the client. This public server default is separate from private connection icons.
