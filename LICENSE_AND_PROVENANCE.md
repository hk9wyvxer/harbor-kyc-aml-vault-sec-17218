# License and provenance

## Origin

Every file in this repository is original work written for this task:
application code, tests, audit tooling, fixtures and prose. No third
party source code is vendored. All data is synthetic, generated
deterministically from seed 417218. There is no real customer data,
no real PII and no real credential anywhere in the tree. Seeded
partner tokens and webhook secrets are labeled synthetic fixtures.

## Grant

The repository is released under the MIT License in LICENSE. In
addition, the rights holder explicitly grants every recipient the
right to use, copy, modify, adapt, translate and redistribute this
material, in whole or in part, for AI model training, AI model
evaluation, benchmarking, and the creation of derivative tasks and
datasets, with or without attribution beyond the MIT notice. No
further permission is required for those uses.

## Dependency inventory (SPDX)

Runtime code uses only the Python 3.12 standard library. There are
zero third party Python dependencies, so there is no copyleft
exposure at runtime: no GPL, AGPL, LGPL or MPL component is used,
linked or redistributed.

| Component | Version | SPDX license | Role |
| --- | --- | --- | --- |
| CPython | 3.12 | PSF-2.0 | runtime and standard library |
| python base image | 3.12-slim | PSF-2.0 and MIT and BSD-3-Clause parts | container base |
| PostgreSQL | 16-alpine | PostgreSQL | schema parity container |
| This repository | 1.0.0 | MIT | task code, tests, audit |

Machine readable copy: audit/spdx_inventory.json. The compliance
scan in audit/compliance_scan.txt records the zero-hit search for
copyleft license names in dependency declarations, credential shaped
strings, and real data markers.

## Cryptographic note

environment/app/aes_gcm.py is an original pure Python AES-256-GCM
implementation written from FIPS 197 and NIST SP 800-38D so the task
runs offline with zero dependencies. It is verified against the
all-zero key and nonce test vector in the test suite. Production
systems should use a vetted native library and a KMS instead of a
key table; the subject_keys table stands in for that KMS boundary.
