# gemvc/mesh-identity 0.1.3 (candidate, unpublished)

Additive user delegation on top of 0.1.2 workload authentication. No change to `WorkloadProof` wire form, enrollment, or existing public APIs.

Grant revocation is irreversible for a grant id. Optional `FileGrantRevocationCheckpoint` stores a durable anti-rollback high water and tombstones so a restart plus an older signed snapshot cannot restore a revoked grant. Missing checkpoints stay unavailable. Reinstatement requires a new grant id. This is not Mesh Sync.

Depends on `gemvc/mesh-contracts` `^0.4.1`. Publish-ready `composer.json` has no `version` field and no path repositories. Local unpublished development: `COMPOSER=composer.local.json composer install`. Do not publish until contracts 0.4.1 is on Packagist.

See [DELEGATION.md](DELEGATION.md).
