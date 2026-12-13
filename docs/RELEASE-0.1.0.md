# gemvc/mesh-identity 0.1.0

First release. RS256 membership trust, enrollment, renewal, and workload authentication. Depends on `gemvc/mesh-contracts` `^0.3`.

`Enrollment::enroll()` and `renew()` return `EnrollmentResult`: the credential and the detached signature over `CanonicalMembership` version 2. The operator authorizer grants capabilities. A generated key pair is not membership. Workload proofs are compact RS256 JWS tokens signed by the member key and checked against the membership the authority stored.

In-memory replay and challenge stores are process-local. They are not distributed replay protection. There is no HTTP transport, registry, or revocation database.

The wire format is not production-qualified until a second implementation accepts the same bytes.
