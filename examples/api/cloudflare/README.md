# Cloudflare API — list zones

Runnable read-only example. `GET https://api.cloudflare.com/client/v4/zones` uses an existing API token with Zone Read permission restricted to the intended zones. Use the token value in the admin credential field, or provide `CLOUDFLARE_READ_TOKEN` through the generated host's secret store. Optional `page` and `per_page` parameters support bounded pagination.

This API example requires no Workers deployment permission. XENO's separate hosting setup uses the operator's own Cloudflare authorization. [Official endpoint and permission reference](https://developers.cloudflare.com/api/zones/methods/list/).

See [local run instructions](../README.md#use-a-runnable-profile). Tested locally with synthetic responses; live provider acceptance is unverified.
