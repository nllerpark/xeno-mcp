# Google Cloud — Resource Manager project metadata

Runnable read-only bearer example. `GET https://cloudresourcemanager.googleapis.com/v3/projects/{project}` reads a project identified by its project number. Prerequisites include an enabled Resource Manager API, the caller's `resourcemanager.projects.get` IAM permission on the project, and an externally issued OAuth access token with `https://www.googleapis.com/auth/cloudplatformprojects.readonly` (or `cloud-platform.read-only`). Supply the token in the admin credential field or `GCP_READ_TOKEN` secret. The MCP path argument is the project number alone.

[Resource Manager projects.get](https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/get).

See [local run instructions](../README.md#use-a-runnable-profile). Tested locally with synthetic responses; live provider acceptance is unverified.

## Service-account authentication (reference-only, unsupported acquisition)

Service-account token acquisition requires an authorized service account, an appropriate IAM role on the target, a trusted signing or workload identity mechanism, and Google OAuth access-token issuance. For private-key JWT assertion exchange, the service account signs an RS256 assertion with issuer, scope, audience, issue and expiry claims; the Google token endpoint exchanges it for an access token. Domain-wide delegation requires separate Workspace administrator authorization. XENO has no generic service-account signing, Workload Identity Federation, metadata credential, impersonation or automatic refresh adapter. Do not submit a service-account JSON key as a bearer credential. Only an independently acquired valid access token is accepted by the runnable profile.

[Google service-account OAuth](https://developers.google.com/identity/protocols/oauth2/service-account).
