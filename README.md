# @absolutejs/linked-providers

Shared linked-provider credential and resolver contracts for AbsoluteJS packages.

This package is intentionally narrow. It provides:

- linked provider grant and binding types
- resolved credential and token lease types
- generic linked-provider resolver contracts
- durable store contracts for grants and bindings

## Installation

```sh
bun add @absolutejs/linked-providers
```

## Resolver contract

```ts
import type {
  LinkedProviderCredentialResolver,
  ResolveLinkedProviderCredentialInput,
} from "@absolutejs/linked-providers";

export const resolveConnectorCredential = (
  resolver: LinkedProviderCredentialResolver,
  input: ResolveLinkedProviderCredentialInput,
) => resolver.resolveCredential(input);
```

It does not provide:

- OAuth routes
- token refresh implementations
- provider SDK clients
- RAG or connector runtime code

That split is intentional:

- `@absolutejs/auth` implements these contracts
- `@absolutejs/absolute` consumes these contracts
- this package stays the neutral source of truth between them

## Health checks

`@absolutejs/linked-providers/health` gives checks for `@absolutejs/health`
(an optional peer):

```ts
import { createLinkedProvidersHealthChecks } from "@absolutejs/linked-providers/health";

createLinkedProvidersHealthChecks();
```

| Check                         | Fails when                                                                                                                  |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `linked_providers_tokens`     | Token leases or refreshes keep failing, keyed by connector provider. A misconfigured provider connection fails at once.     |
| `linked_providers_provider`   | Callers keep reporting `provider_error` or `rate_limited` (degraded).                                                       |
| `linked_providers_store`      | The grant or binding store keeps failing, keyed by method.                                                                  |
| `linked_providers_encryption` | Stored tokens can't be encrypted or decrypted: the wrong key, tampered ciphertext, or grants never migrated. Fails at once. |

An account holder who revoked access, or a credential missing a scope, is that
person's to fix and never counts.

`createEncryptedLinkedProviderGrantStore` records itself. A resolver or store
from elsewhere records through `watchLinkedProviderResolver`,
`watchLinkedProviderGrantStore` and `watchLinkedProviderBindingStore`; a store
that encrypts with its own cipher records through
`recordLinkedProviderEncryption`;
wrapping twice records once.

## Migrating to 0.1

Create one server-side `createScopedLinkedResolver` per verified tenant, owner, grant, binding, connector, external account, purpose and explicit scope list. Supply live `authorize` checks and a short `maxLeaseMs`. Use an empty scope list only for explicitly approved unscoped operations. Empty binding scopes grant no named scopes. Set `allowNonExpiring: true` only for verified non-expiring provider tokens. Lease expiry limits local use. A provider token may remain effective afterward, so keep it inside the trusted connector and enforce provider-side revocation too.

Call resolveCredential before each getAccessToken and pass the exact returned object once. A concurrent refresh can invalidate that object. Report a failure with the same object. A new resolution requires current authorization. Never persist handles or tokens from the response. Host refresh callbacks must disable retries and validate provider identity, token response and expiry. A pending claim blocks use across restarts.

Use Auth's protected PostgreSQL or Neon HTTP implementation or implement LinkedAccountStore. Reads must be authoritative. Commit must atomically compare the expected revision and store the protected successor and audit event. Never delete revision history. Grant and binding IDs must be stable and unique in their tenant. The callback receives decrypted grant fields in memory. Do not log them.

Stop all old writers before migrating. Reconcile every grant, account, scope and tenant against independent evidence. With reviewLinkedAccount, adopt verified active records once at expected revision zero. Require new authorization for missing evidence. Use a trusted operator verifier for every decision. Record only safe evidence references. After uncertain refresh, inspect the protected store as an operator. Require the exact pending claim, stopped workers and verified rotated credentials for recovery, or revoke and obtain fresh authorization. Never replay an uncertain refresh. Use synthetic mode solely for offline fixtures.
