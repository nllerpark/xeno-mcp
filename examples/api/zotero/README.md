# Zotero API — compatibility reference

Use [Zotero personal library onboarding](../../../docs/RELEASE_AND_PROVIDER_SETUP.md#zotero-personal-library) to connect an independent owner’s library with a personal API key or a configured Zotero OAuth app. XENO verifies the library ID and read permissions with Zotero and exposes the dedicated search, collection, and item tools.

The provider-specific declarative specification and read and write-extension policies live in `src/services/zotero/declarative-spec.ts`. The legacy Zotero owner flow exposes the dedicated versioned writes under explicit write grants. Local tests use synthetic credentials and provider fixtures.
