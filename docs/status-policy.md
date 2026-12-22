# Applying token status in a relying party

Verify the referenced credential first, including its signature, issuer and
expiration. Extract its authenticated status reference and configure the status
list verifier with an approved key or key resolver.

Configure the resolver with exact HTTPS URLs from local trust configuration and
the status issuer key authorized for those lists. Include any approved redirect
destinations. Derive this configuration from the verified credential issuer,
including its validated certificate identity when applicable. URLs from the
credential alone do not establish trust. The PSR-18 client must verify TLS, disable
automatic redirects, and enforce transport timeouts and download limits.

Configure `StatusListTokenVerifier(maxAgeSeconds: ...)` to bound the age of a
current signed list, even when a provider or cache replays a still-unexpired token.
Choose this bound based on the issuer's publication interval and the relying
party's maximum tolerable delay in detecting revocation.

```php
use K2gl\TokenStatusList\StatusReference;

$reference = StatusReference::fromClaim($verifiedStatusClaim);
$status = $resolver->check($reference);

if (! $status->isValid()) {
    throw new RuntimeException('Credential status does not authorize this operation');
}
```

Treat a failed status lookup or verification according to the operation's
security policy. For an operation requiring a valid status, fail closed when
status cannot be established. Cached list tokens are subject to their signed TTL
and expiration and are verified again before reuse. Treat the cache as trusted
local storage for the original fetch timestamps.

See [checking the status](../README.md#check-the-status-of-a-token-relying-party)
for the resolver setup and supported status values.
