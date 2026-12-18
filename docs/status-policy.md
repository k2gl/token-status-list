# Applying token status in a relying party

Verify the referenced credential first, including its signature, issuer and
expiration. Extract its authenticated status reference and configure the status
list verifier with an approved key or key resolver.

Use a PSR-18 client whose outbound request policy matches your trust model. Status
list URLs come from credentials, and redirects can lead to another destination.
Limit network access to approved destinations when operating in a restricted
environment.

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
and expiration and are verified again before reuse.

See [checking the status](../README.md#check-the-status-of-a-token-relying-party)
for the resolver setup and supported status values.
