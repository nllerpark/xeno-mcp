# Reference examples — approved 2026-12-20

Zotero + Microsoft To Do + OneNote are the selected reference examples. Preserve Phase 5 refinement priority; implement Microsoft Graph examples after the proof gates, with delegated least-privilege OAuth 2 authorization code PKCE, explicit operation approval, mock-provider tests, and no real credentials or deployment. Use official Graph API contracts; reject unsupported OData, HTML and multipart semantics rather than silently approximating. Document provider-specific extensions and prove their obligations. No commit or push.

## Additional approved reference requirements
Add Zenodo as fourth reference. Test Zotero full OAuth 1.0a lifecycle and Graph/Zenodo OAuth 2.0 with local mock providers; include negative auth cases. Zenodo Sandbox is a separate opt-in integration target, never publish or mint DOI on production. Mock uploads and publication approval/no replay; unsupported multipart must be rejected until verified. No real credentials or external writes.
