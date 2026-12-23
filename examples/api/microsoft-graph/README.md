# Microsoft Graph — signed-in profile

Runnable read-only example. `GET https://graph.microsoft.com/v1.0/me` requires an existing Graph access token for a signed-in user with delegated `User.Read`. Application-only tokens cannot call `/me`. Supply the opaque token through the credential field or `GRAPH_READ_TOKEN` secret. The optional `$select` query parameter limits returned properties.

The example uses a supplied bearer token. The existing separately compiled [To Do and OneNote OAuth examples](../../../docs/REFERENCE_EXAMPLES.md) cover authorization-code policies with synthetic lifecycle tests. Use the separate [managed Microsoft Graph onboarding flow](../../../docs/RELEASE_AND_PROVIDER_SETUP.md#managed-microsoft-graph-connections) to authorize To Do task reads or OneNote notebook, section and page metadata reads. [Graph get user](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0), [user permissions](https://learn.microsoft.com/en-us/graph/api/resources/users?view=graph-rest-1.0).

A managed connection requests only its selected Graph read permission. Microsoft can include previously consented Graph permissions in the token response. XENO accepts the selected permission alongside previously granted `Tasks.Read`, `Notes.Read`, or `User.Read`, and rejects any other Graph permissions. The connection exposes only its selected profile and operations. [Microsoft Entra token scope behavior](https://learn.microsoft.com/en-us/entra/identity-platform/reference-breaking-changes#conditional-access-will-only-trigger-for-explicitly-requested-scopes)

See [local run instructions](../README.md#use-a-runnable-profile). Tested locally with synthetic responses; live provider acceptance is unverified.
