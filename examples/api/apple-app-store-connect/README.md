# Apple App Store Connect — reference-only

A candidate read-only operation is `GET https://api.appstoreconnect.apple.com/v1/apps`. App Store Connect requires a short-lived JWT signed with ES256. A team API key requires the private key, key ID and issuer ID, with a permitted role for the relevant apps. Individual keys use their documented subject claim instead of the team issuer. The JWT must include the documented audience and expiry; an optional scope can restrict requests to the intended GET.

The generic compiler does not implement App Store Connect JWT creation, rotation or Apple key management. A static bearer template would only attach a pre-signed token until expiry. This example is reference-only and has no runnable profile or key acquisition step. [Apple token requirements](https://developer.apple.com/documentation/appstoreconnectapi/generating-tokens-for-api-requests).
