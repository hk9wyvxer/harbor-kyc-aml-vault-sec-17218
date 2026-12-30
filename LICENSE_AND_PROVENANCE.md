# License and provenance

## Origin

Application code, tests, audit tooling, fixtures and prose in this
repository are original work written for this task. Third party
Python packages are installed from pinned requirements and are not
vendored. All data is synthetic, generated deterministically from
seed 417218. There is no real customer data, no real PII and no real
credential in the tree. Seeded partner tokens, the webhook secret
and Compose database password are labeled synthetic fixtures.

## Grant

The repository is released under the MIT License in LICENSE. In
addition, the rights holder explicitly grants every recipient the
right to use, copy, modify, adapt, translate and redistribute this
material, in whole or in part, for AI model training, AI model
evaluation, benchmarking, and the creation of derivative tasks and
datasets, with or without attribution beyond the MIT notice. No
further permission is required for those uses.

## Dependency inventory

Direct runtime dependencies are pg8000 1.31.2 under BSD-3-Clause and
redis 5.2.1 under MIT. Pinned transitive dependencies are
python-dateutil 2.9.0.post0 under Apache-2.0 OR BSD-3-Clause,
scramp 1.4.5 under MIT-0, asn1crypto 1.5.1 under MIT and six 1.16.0
under MIT. The inventory contains zero GPL, AGPL or LGPL components.

Component table:

| Component | Version | SPDX license | Role |
| --- | --- | --- | --- |
| CPython | 3.12 | PSF-2.0 | runtime |
| python base image | 3.12-slim | PSF-2.0 AND MIT AND BSD-3-Clause | container base |
| PostgreSQL | 16.4-alpine | PostgreSQL | live database service |
| Redis | 7.2-alpine | BSD-3-Clause | live cache service |
| pg8000 | 1.31.2 | BSD-3-Clause | direct PostgreSQL driver |
| redis-py | 5.2.1 | MIT | direct Redis driver |
| python-dateutil | 2.9.0.post0 | Apache-2.0 OR BSD-3-Clause | transitive dependency |
| scramp | 1.4.5 | MIT-0 | transitive dependency |
| asn1crypto | 1.5.1 | MIT | transitive dependency |
| six | 1.16.0 | MIT | transitive dependency |
| This repository | 3.0.0 | MIT | task code, tests, audit |

Machine readable copy: audit/spdx_inventory.json. The compliance
scan records credential pattern hits, banned punctuation hits and
dependency declaration hits.

## Cryptographic note

environment/app/aes_gcm.py is an original pure Python AES-256-GCM
implementation written from FIPS 197 and NIST SP 800-38D. It is
verified against the all-zero key and nonce test vector in the test
suite. Production systems should use a vetted native library and a
KMS. The subject_keys table stands in for that KMS boundary in this
synthetic task.
