# AWS APIs — reference-only

A candidate read-only operation is listing S3 buckets with an IAM principal authorized for `s3:ListAllMyBuckets`. AWS SigV4 requires an access key ID, secret access key and, for temporary credentials, a session token. The signature binds the actual request method, path, query, selected headers, payload hash, service, region and date using the prescribed canonicalization and scoped signing key. The API verifies the resulting Authorization signature.

XENO has no generic SigV4/SigV4a request signer or AWS credential provider. An opaque raw Authorization string cannot express the per-request signature contract. This reference has no runnable compiler profile. A future adapter would need request-bound signing, least-privilege credential sourcing, expiry and host egress conformance. [AWS signing protocol](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html).
