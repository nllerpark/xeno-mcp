# Source references and licensing

XENO — eXtensible External Network Operations.
Copyright (c) 2026 Park Junhu. Original project source is BSD-3-Clause; see LICENSE.

Protocol references and dependency information are documented in [Implementation Status](REFINEMENT_COVERAGE_MATRIX.md). Provider-specific source references are recorded with their adapters and reference profiles.

Normal protocol libraries, build tools and other dependencies retain their respective licenses. BSD licensing of XENO does not relicense dependencies. Document direct dependencies, exact versions and their own licenses in the dependency report; keep package-lock.json. No licensing conclusion should be inferred for an unidentified dependency.

Contributor workflow: preserve the original XENO notices, record substantial borrowed material explicitly if any is ever introduced, and avoid embedding real credentials or operator-specific accounts in source/configuration.

Date: 2026-12-19 (Asia/Seoul).

2026-12-22 (Asia/Seoul): the [ClickUp read-only profile](../examples/api/clickup-readonly/README.md) is an original bounded adaptation of the provider's published REST v2 OpenAPI document. Its source URL, retrieval date, exact byte count, digest, retained operations and schema adjustments are recorded alongside the profile. No live-account data or credentials were used.

2026-12-22 (Asia/Seoul): extended the ClickUp read-only profile and added a separate [opt-in task CRUD profile](../examples/api/clickup-task-crud/README.md). A fresh public download matched the previously recorded byte count and SHA-256. The adapted paths, operation IDs, input subset and omitted heterogeneous response schemas are documented with the profiles.
