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
