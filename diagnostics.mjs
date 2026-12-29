// Read only source facts supplied by Doctor. Never inspect live accounts.
const from = "@absolutejs/linked-providers";
const resolver = [
  "listBindings",
  "resolveCredential",
  "getAccessToken",
  "reportFailure",
];
const grants = ["getGrant", "listGrantsByOwner", "saveGrant"];
const bindings = [
  "getBinding",
  "listBindingsByOwner",
  "listBindingsByGrant",
  "saveBinding",
];
const watchers = {
  watchLinkedProviderResolver: resolver,
  watchLinkedProviderGrantStore: grants,
  watchLinkedProviderBindingStore: bindings,
};
const targets = [
  { from, name: "createScopedLinkedResolver", methods: resolver },
  { from, name: "createEncryptedLinkedProviderGrantStore", methods: grants },
  { from, name: "reviewLinkedAccount" },
  { from, name: "requireScopedResolver" },
  ...["createLinkedProvidersHealthChecks", ...Object.keys(watchers)].map(
    (name) => ({ from: from + "/health", name }),
  ),
];
const purposes = [
  "interactive_test",
  "agent_action",
  "background_sync",
  "backfill",
];
const text = (v) => typeof v === "string" && v.trim() !== "" && v === v.trim();
function inspectLinkedProviders(r, { absent, unknown }) {
  const { call: c, get, errors, pending, warnings, prod } = r;
  const second = (k) => c.argumentLiteral(1, k);
  function check(k, v, valid, optional = false) {
    if (optional && v === absent) return;
    if (v === unknown) pending.add(k);
    else if (!valid(v)) errors.add("Provide a valid " + k);
  }
  const one = (k, v, choices, optional) =>
    check(k, v, (x) => choices.includes(x), optional);
  function scopes(index, key, compare = false) {
    const v = c.argumentLiteral(index, key);
    if (compare && v === absent) return;
    const items =
      index === 0
        ? c.members(key, "list")
        : c.argumentMembers(index, key, "list");
    if (!items) {
      check(key, v, () => false);
      return;
    }
    if (prod && !items.length && !compare)
      warnings.add("Confirm that no provider scopes are required");
    const allowed = compare
      ? c
          .receiverMembers("scope.requiredScopes")
          ?.map((i) => i.literal("$self"))
      : undefined;
    const seen = new Set();
    for (const item of items) {
      const value = item.literal("$self");
      check(key, value, text);
      if (!text(value)) continue;
      if (seen.has(value)) errors.add("Remove duplicate scopes");
      seen.add(value);
      if (compare && !allowed?.includes(value)) {
        if (!allowed || allowed.includes(unknown))
          pending.add("scope.requiredScopes");
        else errors.add("Request only configured scopes");
      }
    }
  }
  function store(prefix) {
    for (const name of ["read", "commit"]) r.callback(prefix + name);
    one(prefix + "durable", get(prefix + "durable"), [true]);
  }
  if (c.name in watchers) {
    for (const method of watchers[c.name]) r.callback(method);
    return;
  }
  if (c.name === "createLinkedProvidersHealthChecks") {
    if (c.invalidOptions) errors.add("Use health options");
    r.limit("windowMs");
    r.limit("graceMs", 0);
    r.limit("failAfter");
    r.callback("now", true);
    r.optionalText("group");
    return;
  }
  if (c.name === "requireScopedResolver") {
    const tenant = c.argumentLiteral(1);
    check("tenant", tenant, text, true);
    if (get("mode") === "synthetic") {
      if (prod)
        warnings.add("Reserve synthetic resolvers for offline fixtures");
      return;
    }
    one("mode", get("mode"), ["durable"]);
    check("scope.tenant", get("scope.tenant"), text);
    if (
      text(tenant) &&
      text(get("scope.tenant")) &&
      get("scope.tenant") !== tenant
    )
      errors.add("Match the resolver tenant");
    return;
  }
  if (c.name === "reviewLinkedAccount") {
    store("");
    check("verify", c.argumentCallback(2), (x) => x === true);
    for (const key of ["actor", "evidence", "key.tenant", "key.grantId"])
      check(key, second(key), text);
    const op = second("operation"),
      rev = second("expected");
    one("operation", op, ["authorize", "adopt", "revoke", "recover"]);
    check(
      "expected",
      rev,
      (x) => Number.isSafeInteger(x) && x >= 0 && x < Number.MAX_SAFE_INTEGER,
    );
    if (op === "adopt" && typeof rev === "number" && rev !== 0)
      errors.add("Adopt only at revision zero");
    if (["recover", "revoke"].includes(op) && rev === 0)
      errors.add("Use an existing account revision");
    if (op === "recover") {
      check("claim", second("claim"), text);
      one("workersStopped", second("workersStopped"), [true]);
    }
    if (["adopt", "authorize", "recover"].includes(op)) {
      const id = second("grant.id");
      check("grant.id", id, text);
      if (
        text(id) &&
        text(second("key.grantId")) &&
        id !== second("key.grantId")
      )
        errors.add("Match the account grant");
      if (op !== "recover") {
        const list = c.argumentMembers(1, "bindings", "list");
        if (!list) check("bindings", second("bindings"), () => false);
        else {
          if (!list.length) errors.add("Supply bindings");
          const ids = new Set();
          for (const item of list) {
            const binding = item.literal("id");
            check("binding id", binding, text);
            if (text(binding) && ids.has(binding))
              errors.add("Use distinct binding IDs");
            ids.add(binding);
            check(
              "binding grantId",
              item.literal("grantId"),
              (x) => text(x) && (!text(id) || x === id),
            );
          }
        }
      }
    }
    return;
  }
  if (c.name === "createEncryptedLinkedProviderGrantStore") {
    if (c.method === "saveGrant") {
      r.text("id");
      r.text("ownerRef");
      return;
    }
    if (c.method) {
      r.text("$self");
      return;
    }
    r.methods("store", ...grants);
    r.required("key");
    one("allowLegacyReads", get("allowLegacyReads"), [true, false], true);
    if (prod && get("allowLegacyReads") === true)
      warnings.add("Confirm legacy reads are still needed");
    return;
  }
  if (c.method === "reportFailure" || c.method === "getAccessToken") {
    r.required("$self");
    if (c.method === "reportFailure")
      one("code", second("code"), [
        "unauthorized",
        "revoked",
        "insufficient_scope",
        "provider_error",
        "rate_limited",
      ]);
    else {
      r.secondary("minValidityMs", 0);
      const min = second("minValidityMs"),
        max = c.receiverLiteral("maxLeaseMs");
      if (typeof min === "number" && typeof max === "number" && min >= max)
        errors.add("Keep minValidityMs below maxLeaseMs");
      scopes(1, "requiredScopes", true);
    }
    return;
  }
  if (c.method) {
    const list = c.method === "listBindings";
    for (const k of list
      ? ["ownerRef", "connectorProvider"]
      : [
          "ownerRef",
          "connectorProvider",
          "purpose",
          "bindingId",
          "externalAccountId",
        ]) {
      const v = get(k),
        expected = c.receiverLiteral("scope." + k);
      check(
        k,
        v,
        text,
        list
          ? k === "connectorProvider"
          : ["bindingId", "externalAccountId"].includes(k),
      );
      if (text(v) && text(expected) && v !== expected)
        errors.add("Match scoped " + k);
    }
    if (list) one("status", get("status"), ["active", "restricted"], true);
    else scopes(0, "requiredScopes", true);
    return;
  }
  if (r.object("store")) store("store.");
  if (r.object("scope")) {
    for (const k of [
      "tenant",
      "ownerRef",
      "bindingId",
      "grantId",
      "externalAccountId",
      "connectorProvider",
    ])
      check("scope." + k, get("scope." + k), text);
    one("scope.purpose", get("scope.purpose"), purposes);
    scopes(0, "scope.requiredScopes");
  }
  r.required("maxLeaseMs");
  r.limit("maxLeaseMs");
  r.callback("authorize");
  r.callback("refresh", true);
  r.callback("now", true);
  one("allowNonExpiring", get("allowNonExpiring"), [true, false], true);
  one("failurePolicy", get("failurePolicy"), ["latch", "record"], true);
  if (prod && get("allowNonExpiring") === true)
    warnings.add("Confirm non-expiring grants are approved");
  if (prod && get("failurePolicy") === "record")
    warnings.add(
      "Confirm the host handles unauthorized and insufficient-scope reports",
    );
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "linked-providers diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspectLinkedProviders);
  },
};
