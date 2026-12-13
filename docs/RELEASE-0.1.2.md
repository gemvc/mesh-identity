# gemvc/mesh-identity 0.1.2

Depends on `gemvc/mesh-contracts` `^0.4`. Composer `^0.3` does not allow 0.4.0. Production cryptographic code is unchanged.

`RequestBinding` version 1 is unchanged and does not cover content metadata. Adapters build binding version 2 and this package compares the opaque string. A version 2 verifier does not accept a version 1 proof.

A request workload proof does not authenticate the HTTP response. A payload statement checked against the consumer's current membership does not prove the producer was authorized at publication time.
