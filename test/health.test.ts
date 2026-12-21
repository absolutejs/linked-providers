import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  createEncryptedLinkedProviderGrantStore,
  type LinkedProviderCredentialResolver,
  type LinkedProviderGrant,
  type LinkedProviderGrantStore,
  type ResolvedLinkedProviderCredential,
} from "../src";
import {
  clearLinkedProvidersHealthLog,
  createLinkedProvidersHealthChecks,
  type LinkedProvidersHealthCheckName,
  recordLinkedProviderEncryption,
  watchLinkedProviderResolver,
} from "../src/health";
import { linkedProvidersHealthEvents } from "../src/healthLog";

beforeEach(() => clearLinkedProvidersHealthLog());
afterEach(() => clearLinkedProvidersHealthLog());

const run = async (name: LinkedProvidersHealthCheckName) => {
  const check = createLinkedProvidersHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === name,
  );
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};
const times = async (count: number, call: () => unknown) => {
  for (let index = 0; index < count; index += 1)
    await Promise.resolve()
      .then(call)
      .catch(() => undefined);
};
const newKey = () =>
  crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
const grant: LinkedProviderGrant = {
  accessTokenCiphertext: "access",
  authProviderKey: "google",
  createdAt: 1,
  grantedScopes: [],
  id: "one",
  ownerRef: "alice",
  providerFamily: "google",
  providerSubject: "1",
  status: "active",
  updatedAt: 1,
};
const memory = () => {
  const rows = new Map<string, LinkedProviderGrant>();
  const store: LinkedProviderGrantStore = {
    getGrant: async (id) => rows.get(id),
    listGrantsByOwner: async (owner) =>
      [...rows.values()].filter((row) => row.ownerRef === owner),
    saveGrant: async (row) => {
      rows.set(row.id, row);
    },
  };
  return { rows, store };
};
const credential: ResolvedLinkedProviderCredential = {
  authProviderKey: "google",
  bindingId: "b",
  connectorProvider: "gmail",
  externalAccountId: "x",
  externalAccountType: "mailbox",
  grantId: "one",
  ownerRef: "alice",
  providerFamily: "google",
  scopes: [],
};
const resolverThat = (
  getAccessToken: LinkedProviderCredentialResolver["getAccessToken"],
): LinkedProviderCredentialResolver => ({
  getAccessToken,
  listBindings: () => [],
  reportFailure: () => undefined,
  resolveCredential: () => null,
});
const credentialError = (recovery: string) =>
  Object.assign(new Error("provider connection failed"), {
    code: "x",
    name: "LinkedProviderCredentialError",
    recovery,
  });

describe("linked providers health", () => {
  test("names its checks", () => {
    expect(
      createLinkedProvidersHealthChecks().map((check) => check.name),
    ).toEqual([
      "linked_providers_tokens",
      "linked_providers_provider",
      "linked_providers_store",
      "linked_providers_encryption",
    ]);
  });

  test("the encrypted store passes on a round trip", async () => {
    const { store } = memory();
    const encrypted = createEncryptedLinkedProviderGrantStore({
      key: await newKey(),
      store,
    });
    await encrypted.saveGrant(grant);
    expect((await encrypted.getGrant("one"))?.accessTokenCiphertext).toBe(
      "access",
    );
    expect((await run("linked_providers_encryption")).status).toBe("pass");
    expect((await run("linked_providers_store")).status).toBe("pass");
  });

  test("a key that can't decrypt the stored tokens fails at once", async () => {
    const { store } = memory();
    await createEncryptedLinkedProviderGrantStore({
      key: await newKey(),
      store,
    }).saveGrant(grant);
    const other = createEncryptedLinkedProviderGrantStore({
      key: await newKey(),
      store,
    });
    await times(1, () => other.getGrant("one"));
    expect(await run("linked_providers_encryption")).toMatchObject({
      message: expect.stringContaining("key doesn't match"),
      status: "fail",
    });
  });

  test("unencrypted grants fail until migrated", async () => {
    const { rows, store } = memory();
    rows.set("one", grant);
    const encrypted = createEncryptedLinkedProviderGrantStore({
      key: await newKey(),
      store,
    });
    await times(1, () => encrypted.getGrant("one"));
    expect((await run("linked_providers_encryption")).status).toBe("fail");
  });

  test("a failing grant store fails the store check", async () => {
    const down = async () => {
      throw new Error("connect ECONNREFUSED 127.0.0.1:5432");
    };
    const encrypted = createEncryptedLinkedProviderGrantStore({
      key: await newKey(),
      store: { getGrant: down, listGrantsByOwner: down, saveGrant: down },
    });
    await times(3, () => encrypted.getGrant("one"));
    expect(await run("linked_providers_store")).toMatchObject({
      observed: { failing: ["grants.getGrant"] },
      status: "fail",
    });
  });

  test("a misconfigured provider connection fails tokens at once", async () => {
    const resolver = watchLinkedProviderResolver(
      resolverThat(() => {
        throw credentialError("configuration");
      }),
    );
    await times(1, () => resolver.getAccessToken(credential));
    expect(await run("linked_providers_tokens")).toMatchObject({
      observed: { failing: ["gmail"] },
      status: "fail",
    });
  });

  test("a revoked account or missing scope never counts", async () => {
    const reconnect = watchLinkedProviderResolver(
      resolverThat(() => {
        throw credentialError("reconnect");
      }),
    );
    const scopes = watchLinkedProviderResolver(
      resolverThat(() => {
        throw new Error(
          "Linked provider credential is missing required scopes",
        );
      }),
    );
    await times(5, () => reconnect.getAccessToken(credential));
    await times(5, () => scopes.getAccessToken(credential));
    expect(linkedProvidersHealthEvents("tokens")).toHaveLength(0);
    expect((await run("linked_providers_tokens")).status).toBe("pass");
  });

  test("refreshes that keep failing fail tokens; a lease ends the run", async () => {
    let failing = true;
    const resolver = watchLinkedProviderResolver(
      resolverThat(() => {
        if (failing) throw credentialError("retry");
        return { accessToken: "t", grantedScopes: [] };
      }),
    );
    await times(3, () => resolver.getAccessToken(credential));
    expect((await run("linked_providers_tokens")).status).toBe("fail");
    failing = false;
    await resolver.getAccessToken(credential);
    // Working again; the earlier failures still show until they leave the window.
    expect((await run("linked_providers_tokens")).status).toBe("warn");
  });

  test("reported provider errors count; a revoked account doesn't", async () => {
    const resolver = watchLinkedProviderResolver(
      resolverThat(() => ({ accessToken: "t", grantedScopes: [] })),
    );
    await times(5, () =>
      resolver.reportFailure(credential, { code: "unauthorized" }),
    );
    expect(linkedProvidersHealthEvents("provider")).toHaveLength(0);
    await times(3, () =>
      resolver.reportFailure(credential, { code: "provider_error" }),
    );
    expect(await run("linked_providers_provider")).toMatchObject({
      observed: { failing: ["gmail"] },
      status: "fail",
    });
  });

  test("a store's own cipher records through recordLinkedProviderEncryption", async () => {
    expect(await recordLinkedProviderEncryption("decrypt", () => "token")).toBe(
      "token",
    );
    expect((await run("linked_providers_encryption")).status).toBe("pass");
    await times(1, () =>
      recordLinkedProviderEncryption("decrypt", async () => {
        throw new Error("Decryption failed");
      }),
    );
    expect((await run("linked_providers_encryption")).status).toBe("fail");
  });

  test("wrapping twice records once", async () => {
    const inner = resolverThat(() => ({ accessToken: "t", grantedScopes: [] }));
    const once = watchLinkedProviderResolver(inner);
    expect(watchLinkedProviderResolver(once)).toBe(once);
  });
});
