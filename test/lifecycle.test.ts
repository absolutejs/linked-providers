import { test, expect } from "bun:test";
import {
  createScopedLinkedResolver,
  reviewLinkedAccount,
  type LinkedAccountState,
  type LinkedAccountStore,
  type LinkedProviderGrant,
} from "../src";
const scope = {
  tenant: "t",
  ownerRef: "o",
  grantId: "g",
  bindingId: "b",
  externalAccountId: "e",
  purpose: "agent_action" as const,
  requiredScopes: ["read"],
  connectorProvider: "gmail",
};
const grant: LinkedProviderGrant = {
  id: "g",
  ownerRef: "o",
  authProviderKey: "google",
  providerFamily: "google",
  providerSubject: "s",
  status: "active",
  grantedScopes: ["read"],
  accessTokenCiphertext: "fixture",
  expiresAt: 1,
  createdAt: 1,
  updatedAt: 1,
};
const bindings = [
  {
    id: "b",
    grantId: "g",
    connectorProvider: "gmail",
    externalAccountId: "e",
    externalAccountType: "mailbox",
    status: "active" as const,
    availableScopes: ["read"],
    createdAt: 1,
    updatedAt: 1,
  },
];
const review = {
  key: scope,
  expected: 0,
  actor: "admin",
  evidence: "ticket",
  grant,
  bindings,
  operation: "adopt" as const,
};
const allow = async () => true;
async function fixture() {
  let state: LinkedAccountState | null = null;
  const store: LinkedAccountStore = {
    durable: true,
    read: async () => structuredClone(state),
    commit: async (_, expected, next) => {
      if (expected !== (state?.revision ?? 0)) return false;
      state = structuredClone(next);
      return true;
    },
  };
  await reviewLinkedAccount(store, review, allow);
  return { scope, store, authorize: allow, now: () => 100, maxLeaseMs: 500 };
}
test("one worker dispatches, revocation wins over late rotation", async () => {
  const f = await fixture();
  let calls = 0;
  const stop = Promise.withResolvers<void>(),
    started = Promise.withResolvers<void>();
  const r = createScopedLinkedResolver({
    ...f,
    refresh: async (g) => {
      calls++;
      started.resolve();
      await stop.promise;
      return { ...g, expiresAt: 999 };
    },
  });
  const a = await r.resolveCredential(scope),
    b = await r.resolveCredential(scope);
  const result = Promise.allSettled([
    r.getAccessToken(a!),
    r.getAccessToken(b!),
  ]);
  await started.promise;
  await reviewLinkedAccount(
    f.store,
    { ...review, expected: 2, operation: "revoke" },
    allow,
  );
  stop.resolve();
  expect((await result).map((x) => x.status)).toEqual(["rejected", "rejected"]);
  expect(calls).toBe(1);
  expect((await f.store.read(scope))?.grant.status).toBe("revoked");
});
test("lost result blocks restart until exact recovery", async () => {
  const f = await fixture();
  const r = createScopedLinkedResolver({
    ...f,
    refresh: async () => {
      throw Error("private");
    },
  });
  await expect(
    r.getAccessToken((await r.resolveCredential(scope))!),
  ).rejects.toThrow("review");
  const other = createScopedLinkedResolver(f);
  await expect(other.resolveCredential(scope)).rejects.toThrow();
  const d = {
    ...review,
    expected: 2,
    operation: "recover" as const,
    claim: "wrong",
    workersStopped: true as const,
    grant: { ...grant, expiresAt: 800 },
  };
  await expect(reviewLinkedAccount(f.store, d, allow)).rejects.toThrow();
  await reviewLinkedAccount(
    f.store,
    { ...d, claim: (await f.store.read(scope))!.pending! },
    allow,
  );
  const c = await other.resolveCredential(scope);
  expect((await other.getAccessToken(c!)).expiresAt).toBe(600);
  await expect(other.getAccessToken(c!)).rejects.toThrow();
});
test("rebind fences stale credentials and late failures", async () => {
  const f = await fixture(),
    r = createScopedLinkedResolver({
      ...f,
      refresh: async (g) => ({ ...g, expiresAt: 333 }),
    });
  const a = await r.resolveCredential(scope);
  expect((await r.getAccessToken(a!)).expiresAt).toBe(333);
  const b = await r.resolveCredential(scope);
  await reviewLinkedAccount(
    f.store,
    {
      ...review,
      operation: "authorize",
      expected: 3,
      bindings: [{ ...bindings[0], externalAccountId: "new" }],
    },
    allow,
  );
  await expect(r.reportFailure(a!, { code: "unauthorized" })).rejects.toThrow();
  await expect(r.getAccessToken(b!)).rejects.toThrow();
  await expect(r.resolveCredential(scope)).rejects.toThrow();
  expect((await f.store.read(scope))?.grant.status).toBe("active");
});
test("explicit non-expiring approval, permission and scope", async () => {
  const f = await fixture();
  await reviewLinkedAccount(
    f.store,
    {
      ...review,
      operation: "authorize",
      expected: 1,
      grant: { ...grant, expiresAt: undefined },
    },
    allow,
  );
  const r = createScopedLinkedResolver(f);
  await expect(
    r.resolveCredential({ ...scope, requiredScopes: ["write"] }),
  ).rejects.toThrow();
  await expect(
    r.getAccessToken((await r.resolveCredential(scope))!),
  ).rejects.toThrow();
  const limited = createScopedLinkedResolver({ ...f, allowNonExpiring: true });
  expect(
    (await limited.getAccessToken((await limited.resolveCredential(scope))!))
      .expiresAt,
  ).toBe(600);
  const blocked = createScopedLinkedResolver({
    ...f,
    authorize: async () => false,
  });
  await expect(blocked.resolveCredential(scope)).rejects.toThrow();
});

test("a refused lease cannot later change the account through a provider report", async () => {
  const f = await fixture();
  const resolver = createScopedLinkedResolver({
    ...f,
    authorize: async ({ operation }) => operation !== "lease",
  });
  const handle = await resolver.resolveCredential(scope);
  await expect(resolver.getAccessToken(handle!)).rejects.toThrow();
  await expect(
    resolver.reportFailure(handle!, { code: "unauthorized" }),
  ).rejects.toThrow();
  expect((await f.store.read(scope))?.revision).toBe(1);
});
test("an in-flight lease cannot be reported before it is issued", async () => {
  const f = await fixture();
  const started = Promise.withResolvers<void>(),
    resume = Promise.withResolvers<void>();
  const resolver = createScopedLinkedResolver({
    ...f,
    refresh: async (g) => ({ ...g, expiresAt: 999 }),
    authorize: async ({ operation }) => {
      if (operation === "lease") {
        started.resolve();
        await resume.promise;
      }
      return true;
    },
  });
  const handle = await resolver.resolveCredential(scope);
  const task = Promise.resolve(resolver.getAccessToken(handle!)).catch(
    () => null,
  );
  await started.promise;
  try {
    await expect(
      resolver.reportFailure(handle!, { code: "provider_error" }),
    ).rejects.toThrow();
  } finally {
    resume.resolve();
  }
  expect(await task).not.toBeNull();
  await resolver.reportFailure(handle!, { code: "rate_limited" });
  expect((await f.store.read(scope))?.revision).toBe(4);
});
