import type {
  LinkedProviderGrant,
  LinkedProviderBinding,
  LinkedProviderCredentialResolver,
  ResolvedLinkedProviderCredential,
  LinkedProviderResolutionPurpose,
} from "./index";
import { watchLinkedProviderResolver } from "./healthWatch";

export type LinkedAccountKey = { tenant: string; grantId: string };
export type LinkedAccountState = {
  revision: number;
  grant: LinkedProviderGrant;
  bindings: LinkedProviderBinding[];
  pending?: string;
};
export type LinkedAccountAudit = {
  operation:
    | "authorize"
    | "adopt"
    | "recover"
    | "revoke"
    | "claim"
    | "rotate"
    | "failure";
  actor: string;
  evidence: string;
  at: number;
};
export type LinkedAccountStore = {
  durable: true;
  read: (key: LinkedAccountKey) => Promise<LinkedAccountState | null>;
  // Insert at revision one or atomically replace expected revision with its successor.
  // The audit entry must commit together with the protected state.
  commit: (
    key: LinkedAccountKey,
    expected: number,
    next: LinkedAccountState,
    audit: LinkedAccountAudit,
  ) => Promise<boolean>;
};
export type LinkedAccountScope = LinkedAccountKey & {
  ownerRef: string;
  bindingId: string;
  externalAccountId: string;
  connectorProvider: string;
  purpose: LinkedProviderResolutionPurpose;
  requiredScopes: string[];
};
export type LinkedAccountOptions = {
  scope: LinkedAccountScope;
  store: LinkedAccountStore;
  maxLeaseMs: number;
  allowNonExpiring?: true;
  authorize: (
    request: LinkedAccountScope & {
      operation: "resolve" | "list" | "lease" | "refresh" | "report";
      revision: number;
    },
  ) => Promise<boolean>;
  refresh?: (grant: LinkedProviderGrant) => Promise<LinkedProviderGrant>;
  now?: () => number;
  failurePolicy?: "latch" | "record";
};
export type ScopedLinkedResolver = LinkedProviderCredentialResolver & {
  readonly scope: Readonly<LinkedAccountScope>;
  readonly mode: "durable";
};
function check(ok: unknown): asserts ok {
  if (!ok) throw Error("Linked account unavailable or changed");
}
function text(s: unknown) {
  return typeof s === "string" && s.trim() !== "" && s.trim() === s;
}
function scopes(s: string[]) {
  return Array.isArray(s) && s.every(text) && new Set(s).size === s.length;
}
function contains(s: string[], required: string[]) {
  return scopes(s) && scopes(required) && required.every((v) => s.includes(v));
}
function positive(n: number) {
  return Number.isSafeInteger(n) && n > 0;
}
function validate(key: LinkedAccountKey, state: LinkedAccountState) {
  const { grant: g, bindings, revision } = state;
  check(
    [
      key.tenant,
      key.grantId,
      g.ownerRef,
      g.authProviderKey,
      g.providerSubject,
      g.providerFamily,
    ].every(text) &&
      g.id === key.grantId &&
      positive(revision) &&
      scopes(g.grantedScopes),
  );
  check(g.expiresAt === undefined || positive(g.expiresAt));
  check(
    bindings.length > 0 &&
      new Set(bindings.map((b) => b.id)).size === bindings.length,
  );
  for (const b of bindings)
    check(
      b.grantId === g.id &&
        [
          b.id,
          b.externalAccountId,
          b.externalAccountType,
          b.connectorProvider,
        ].every(text) &&
        scopes(b.availableScopes),
    );
}
export type LinkedAccountReview = {
  key: LinkedAccountKey;
  expected: number;
  actor: string;
  evidence: string;
} & (
  | {
      operation: "adopt" | "authorize";
      grant: LinkedProviderGrant;
      bindings: LinkedProviderBinding[];
    }
  | {
      operation: "recover";
      claim: string;
      grant: LinkedProviderGrant;
      workersStopped: true;
    }
  | { operation: "revoke" }
);
function sameGrant(a: LinkedProviderGrant, b: LinkedProviderGrant) {
  check(
    a.id === b.id &&
      a.ownerRef === b.ownerRef &&
      a.authProviderKey === b.authProviderKey &&
      a.providerFamily === b.providerFamily &&
      a.providerSubject === b.providerSubject,
  );
}
export async function reviewLinkedAccount(
  store: LinkedAccountStore,
  decision: LinkedAccountReview,
  verify: (decision: LinkedAccountReview) => Promise<boolean>,
) {
  const d = structuredClone(decision);
  const { key, expected, actor, evidence, operation } = d;
  check(
    store.durable === true &&
      text(actor) &&
      text(evidence) &&
      Number.isSafeInteger(expected) &&
      expected >= 0,
  );
  check((await verify(structuredClone(d))) === true);
  const old = await store.read(key);
  check((old?.revision ?? 0) === expected);
  const revision = expected + 1;
  let next: LinkedAccountState;
  if (operation === "revoke") {
    check(old);
    next = {
      revision,
      bindings: old.bindings.map((b) => ({ ...b, status: "disconnected" })),
      grant: {
        ...old.grant,
        status: "revoked",
        accessTokenCiphertext: undefined,
        refreshTokenCiphertext: undefined,
      },
    };
  } else {
    check(d.grant.status === "active" && text(d.grant.accessTokenCiphertext));
    if (old) sameGrant(old.grant, d.grant);
    if (d.operation === "recover") {
      check(
        old &&
          d.workersStopped === true &&
          text(d.claim) &&
          old.pending === d.claim &&
          old.grant.status === "active",
      );
      next = { revision, grant: d.grant, bindings: old.bindings };
    } else {
      check(operation === "authorize" || (operation === "adopt" && !old));
      next = { revision, grant: d.grant, bindings: d.bindings };
    }
  }
  validate(key, next);
  check(
    (await store.commit(key, expected, next, {
      operation,
      actor,
      evidence,
      at: Date.now(),
    })) === true,
  );
  return revision;
}
export function createScopedLinkedResolver(
  options: LinkedAccountOptions,
): ScopedLinkedResolver {
  const {
    store,
    authorize,
    maxLeaseMs,
    allowNonExpiring,
    refresh,
    now = Date.now,
    failurePolicy,
  } = options;
  const scope = structuredClone(options.scope);
  const {
    tenant,
    ownerRef,
    bindingId,
    grantId,
    externalAccountId,
    connectorProvider,
    purpose,
    requiredScopes,
  } = scope;
  const key = { tenant, grantId };
  check(
    store.durable === true &&
      positive(maxLeaseMs) &&
      [
        tenant,
        ownerRef,
        bindingId,
        grantId,
        externalAccountId,
        connectorProvider,
      ].every(text) &&
      scopes(requiredScopes) &&
      [
        "interactive_test",
        "agent_action",
        "background_sync",
        "backfill",
      ].includes(purpose),
  );
  Object.freeze(requiredScopes);
  Object.freeze(scope);
  const issued = new WeakMap<
    ResolvedLinkedProviderCredential,
    { revision: number; phase: "resolved" | "consumed" | "leased" }
  >();
  async function current(
    operation: Parameters<typeof authorize>[0]["operation"],
    expected?: number,
    pending?: string,
  ) {
    const state = await store.read(key);
    check(
      state &&
        state.pending === pending &&
        (expected === undefined || state.revision === expected),
    );
    validate(key, state);
    const { grant: g, revision } = state;
    const b = state.bindings.find((item) => item.id === bindingId);
    check(
      g.status === "active" &&
        g.ownerRef === ownerRef &&
        b?.status === "active" &&
        b.connectorProvider === connectorProvider &&
        b.externalAccountId === externalAccountId &&
        contains(g.grantedScopes, requiredScopes) &&
        contains(b.availableScopes, requiredScopes),
    );
    check((await authorize({ ...scope, operation, revision })) === true);
    check((await store.read(key))?.revision === revision);
    return { state, b, g };
  }
  const matches = (c: ResolvedLinkedProviderCredential) => {
    const marker = issued.get(c);
    check(
      marker &&
        c.ownerRef === ownerRef &&
        c.grantId === grantId &&
        c.bindingId === bindingId &&
        c.externalAccountId === externalAccountId &&
        c.connectorProvider === connectorProvider,
    );
    return marker;
  };
  const audit = (
    operation: LinkedAccountAudit["operation"],
    evidence: string,
  ) => ({ actor: ownerRef, operation, evidence, at: now() });
  const resolver: LinkedProviderCredentialResolver = {
    listBindings: async (input) => {
      check(
        input.ownerRef === ownerRef &&
          (!input.connectorProvider ||
            input.connectorProvider === connectorProvider),
      );
      const { b } = await current("list");
      return input.status && input.status !== b.status
        ? []
        : [structuredClone(b)];
    },
    resolveCredential: async (input) => {
      check(
        input.ownerRef === ownerRef &&
          input.connectorProvider === connectorProvider &&
          input.purpose === purpose &&
          (input.bindingId === undefined || input.bindingId === bindingId) &&
          (input.externalAccountId === undefined ||
            input.externalAccountId === externalAccountId) &&
          contains(requiredScopes, input.requiredScopes ?? []),
      );
      const { g, b, state } = await current("resolve");
      const result: ResolvedLinkedProviderCredential = {
        bindingId,
        grantId,
        ownerRef,
        connectorProvider,
        externalAccountId,
        providerFamily: g.providerFamily,
        authProviderKey: g.authProviderKey,
        externalAccountType: b.externalAccountType,
        scopes: [...requiredScopes],
        label: b.label,
        email: b.email,
        username: b.username,
        capabilities: b.capabilities?.slice(),
      };
      issued.set(result, { revision: state.revision, phase: "resolved" });
      return result;
    },
    getAccessToken: async (c, input) => {
      const marker = matches(c);
      const min = input?.minValidityMs ?? 0;
      check(
        marker.phase === "resolved" &&
          Number.isSafeInteger(min) &&
          min >= 0 &&
          min < maxLeaseMs &&
          contains(requiredScopes, input?.requiredScopes ?? []),
      );
      // Consume before the first await so concurrent lease attempts fail.
      marker.phase = "consumed";
      let { g, state } = await current("lease", marker.revision);
      if (
        !text(g.accessTokenCiphertext) ||
        (g.expiresAt === undefined
          ? allowNonExpiring !== true
          : g.expiresAt <= now() + min)
      ) {
        check(refresh);
        const claim = crypto.randomUUID();
        const revision = state.revision + 1;
        check(
          (await store.commit(
            key,
            state.revision,
            { ...state, revision, pending: claim },
            audit("claim", claim),
          )) === true,
        );
        await current("refresh", revision, claim);
        let rotated: LinkedProviderGrant;
        try {
          rotated = structuredClone(await refresh(structuredClone(g)));
        } catch {
          throw Error("Linked refresh requires review");
        }
        sameGrant(g, rotated);
        check(
          rotated.status === "active" &&
            text(rotated.accessTokenCiphertext) &&
            contains(g.grantedScopes, rotated.grantedScopes),
        );
        const next = {
          revision: revision + 1,
          grant: rotated,
          bindings: state.bindings,
        };
        validate(key, next);
        await current("refresh", revision, claim);
        check(
          (await store.commit(key, revision, next, audit("rotate", claim))) ===
            true,
        );
        marker.revision = next.revision;
        ({ g, state } = await current("lease", marker.revision));
      }
      const time = now();
      const expiresAt = Math.min(time + maxLeaseMs, g.expiresAt ?? Infinity);
      check(
        positive(expiresAt) &&
          expiresAt > time + min &&
          (g.expiresAt !== undefined || allowNonExpiring === true) &&
          text(g.accessTokenCiphertext),
      );
      // A refused or incomplete lease cannot produce a provider outcome.
      marker.phase = "leased";
      return {
        accessToken: g.accessTokenCiphertext!,
        expiresAt,
        grantedScopes: [...requiredScopes],
        tokenType: g.tokenType,
      };
    },
    reportFailure: async (c, report) => {
      const marker = matches(c);
      check(marker.phase === "leased");
      const code = report.code;
      check(
        [
          "unauthorized",
          "revoked",
          "insufficient_scope",
          "provider_error",
          "rate_limited",
        ].includes(code),
      );
      const { state, g } = await current("report", marker.revision);
      const revoke =
        code === "revoked" ||
        (failurePolicy !== "record" && code === "unauthorized");
      const restrict =
        failurePolicy !== "record" && code === "insufficient_scope";
      const next: LinkedAccountState = {
        revision: state.revision + 1,
        grant: revoke
          ? {
              ...g,
              status: "revoked",
              accessTokenCiphertext: undefined,
              refreshTokenCiphertext: undefined,
            }
          : g,
        bindings: state.bindings.map((b) =>
          revoke
            ? { ...b, status: "disconnected" }
            : restrict && b.id === bindingId
              ? { ...b, status: "restricted" }
              : b,
        ),
      };
      check(
        (await store.commit(
          key,
          state.revision,
          next,
          audit("failure", code),
        )) === true,
      );
    },
  };
  return { ...watchLinkedProviderResolver(resolver), scope, mode: "durable" };
}
/** Hosts supply a trusted resolver. Only offline fixtures may opt out. */
export function requireScopedResolver(
  resolver: LinkedProviderCredentialResolver,
  tenant?: string,
) {
  const r = resolver as Partial<ScopedLinkedResolver> &
    LinkedProviderCredentialResolver;
  if (resolver.mode === "synthetic") return;
  check(
    r.mode === "durable" &&
      r.scope &&
      text(r.scope.tenant) &&
      (tenant === undefined || tenant === r.scope.tenant),
  );
}
