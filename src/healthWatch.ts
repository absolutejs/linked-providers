import {
  isLinkedProvidersInfrastructureKind,
  linkedProvidersFailureKind,
  recordLinkedProvidersFailure,
  recordLinkedProvidersProblem,
  recordLinkedProvidersSuccess,
  watchLinkedProvidersCalls,
} from "./healthLog";
import type {
  LinkedProviderBindingStore,
  LinkedProviderCredentialResolver,
  LinkedProviderGrantStore,
  ResolvedLinkedProviderCredential,
} from "./index";

const WATCHED = Symbol.for("@absolutejs/linked-providers/watched-resolver");

const recoveryOf = (error: unknown) => {
  const recovery: unknown =
    error instanceof Object ? Reflect.get(error, "recovery") : undefined;

  return recovery;
};

/* Who has to act decides whether it counts. An account holder who revoked
 * access, or a credential missing a scope, is that person's to fix and says
 * nothing about the app. A provider connection the app misconfigured stops
 * every account at once. */
const recordTokenFailure = (
  credential: ResolvedLinkedProviderCredential,
  error: unknown,
) => {
  const key = String(credential.connectorProvider);
  const recovery = recoveryOf(error);
  if (recovery === "reconnect") return;
  if (recovery === "configuration") {
    recordLinkedProvidersProblem("tokens", key, "credentials");
    return;
  }
  if (recovery === "retry") {
    recordLinkedProvidersFailure("tokens", key, error);
    return;
  }
  const kind = linkedProvidersFailureKind(error);
  if (isLinkedProvidersInfrastructureKind(kind))
    recordLinkedProvidersProblem("tokens", key, kind);
};

/**
 * Wrap a resolver so health sees its token leases and the failures callers
 * report, keyed by connector provider. Implementations (such as
 * `@absolutejs/auth`'s) wrap themselves; wrapping twice records once.
 */
export const watchLinkedProviderResolver = (
  resolver: LinkedProviderCredentialResolver,
) => {
  if (Reflect.get(resolver, WATCHED) === true) return resolver;
  const watched: LinkedProviderCredentialResolver = {
    getAccessToken: async (credential, input) => {
      try {
        const lease = await resolver.getAccessToken(credential, input);
        const key = String(credential.connectorProvider);
        recordLinkedProvidersSuccess("tokens", key);
        // A lease is handed out to call the provider: the provider check's
        // denominator, against which reported provider failures are weighed.
        recordLinkedProvidersSuccess("provider", key);

        return lease;
      } catch (error) {
        recordTokenFailure(credential, error);
        throw error;
      }
    },
    listBindings: (input) => resolver.listBindings(input),
    reportFailure: (credential, report) => {
      const key = String(credential.connectorProvider);
      if (report.code === "provider_error")
        recordLinkedProvidersProblem("provider", key, "down");
      if (report.code === "rate_limited")
        recordLinkedProvidersProblem("provider", key, "busy");

      return resolver.reportFailure(credential, report);
    },
    resolveCredential: (input) => resolver.resolveCredential(input),
  };
  Reflect.set(watched, WATCHED, true);

  return watched;
};

/** Record every grant store call, keyed by method. Wrapping twice records once. */
export const watchLinkedProviderGrantStore = <
  Store extends LinkedProviderGrantStore,
>(
  store: Store,
) => watchLinkedProvidersCalls("store", store, { prefix: "grants." });

/** Record every binding store call, keyed by method. Wrapping twice records once. */
export const watchLinkedProviderBindingStore = <
  Store extends LinkedProviderBindingStore,
>(
  store: Store,
) => watchLinkedProvidersCalls("store", store, { prefix: "bindings." });
