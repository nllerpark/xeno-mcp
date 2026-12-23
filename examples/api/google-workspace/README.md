# Google Workspace — Drive file metadata

Runnable read-only example. `GET https://www.googleapis.com/drive/v3/files` lists accessible file metadata. Prerequisites are an enabled Drive API, a permitted OAuth client and an already issued user access token with `https://www.googleapis.com/auth/drive.metadata.readonly`. The provider may require app verification for restricted scopes. The token belongs in the admin password field or the `GOOGLE_WORKSPACE_READ_TOKEN` compiled-host secret. Optional `pageSize`, `pageToken` and `fields` allow bounded requests. For example, request `nextPageToken,files(id,name)` as `fields`.

XENO imports the existing bearer token. Google sign-in, app verification, token acquisition and refresh are managed separately. [Files list](https://developers.google.com/workspace/drive/api/reference/rest/v3/files/list), [Drive scopes](https://developers.google.com/workspace/drive/api/guides/api-specific-auth).

See [local run instructions](../README.md#use-a-runnable-profile). Tested locally with synthetic responses; live provider acceptance is unverified.
