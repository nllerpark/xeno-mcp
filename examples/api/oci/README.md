# Oracle Cloud Infrastructure APIs — reference-only

A candidate read-only operation is listing compartments visible to an authorized identity. OCI API signing requires the tenancy and user OCIDs, API signing key fingerprint, an RSA private key, the regional service endpoint, and IAM policy granting the relevant read access. The RSA-SHA256 signature binds the method/target and required request headers; payload-bearing requests also bind their body digest and content headers.

XENO has no generic OCI request signer, instance principal credential provider or delegation adapter. Existing static API-key and bearer profiles cannot sign requests. This reference provides no runnable profile or credential acquisition. [OCI request signatures](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm), [OCI signing credentials](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/credentials.htm).
