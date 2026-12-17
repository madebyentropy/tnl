import {
  defineConfig,
  type TnlConfig,
  type TnlConfigContext,
  type TnlConfigForServices,
  type TnlRatePeriod,
  type TnlByteSize,
} from "@madebyentropy/tnl/config";
import { assert, assertType, expectTypeOf, test } from "vitest";

function local<const Services>(services: Services) {
  return { environments: { local: { services } } };
}

test("target encryption choices live under tls", () => {
  defineConfig(local({ db: { postgres: { address: "db.internal:5432", tls: true } } }));
  defineConfig(local({ db: { postgres: { address: "db.internal:5432", tls: false } } }));
  defineConfig(local({ db: { postgres: { address: "db.internal:5432", tls: {} } } }));
  defineConfig(
    local({
      db: {
        postgres: { address: "db.internal:5432", tls: { ca: "aws-rds", allowClassical: true } },
      },
    }),
  );
  defineConfig(
    local({ cluster: { kubernetes: { address: "https://cluster.internal", tls: true } } }),
  );
  defineConfig(
    local({
      db: {
        postgres: { rdsCluster: "orders", region: "us-east-1", tls: { allowClassical: true } },
      },
    }),
  );
  const plaintextCluster = local({
    cluster: { kubernetes: { address: "https://cluster.internal", tls: false } },
  });
  // @ts-expect-error Kubernetes never selects plaintext.
  defineConfig(plaintextCluster);
  const cloudTrust = local({
    db: { postgres: { rdsCluster: "orders", region: "us-east-1", tls: { ca: "system" } } },
  });
  // @ts-expect-error cloud discovery owns certificate trust.
  defineConfig(cloudTrust);
  const plaintextCloud = local({
    db: { postgres: { rdsCluster: "orders", region: "us-east-1", tls: false } },
  });
  // @ts-expect-error cloud targets cannot select plaintext.
  defineConfig(plaintextCloud);
  const oldWrapper = local({
    db: { postgres: { address: "db.internal:5432", targetSecurity: { allowPlaintext: true } } },
  });
  // @ts-expect-error the unreleased wrapper is not project configuration.
  defineConfig(oldWrapper);
});

export const grouped = defineConfig({
  preferredRegions: ["aws:us-west-1", "aws:us-east-1"],
  environments: {
    cloud: {
      via: "office",
      description: "database publisher",
      services: { db: { postgres: { address: "db.internal:5432" }, access: "team" } },
    },
    local: { services: { internal: { http: { app: true } } } },
  },
});

test("environments select integrations and keep one protocol per name", () => {
  assertType<TnlConfig>(grouped);
  // @ts-expect-error relay preferences are an ordered list, not one region.
  defineConfig({ preferredRegions: "aws:us-west-1" });
  // @ts-expect-error a remote environment needs an integration.
  defineConfig({ environments: { cloud: { services: { web: { http: 3000 } } } } });
  // @ts-expect-error the local environment never uses an integration.
  defineConfig({ environments: { local: { via: "office" } } });
  const conflict = {
    environments: {
      local: { services: { orders: { postgres: 5432 } } },
      production: {
        via: "aws-production",
        services: { orders: { mysql: { rdsInstance: "orders" } } },
      },
    },
  };
  // @ts-expect-error orders cannot change protocols.
  defineConfig(conflict);
  // @ts-expect-error factories enforce the same rule.
  defineConfig(() => conflict);
  // @ts-expect-error async factories enforce the same rule.
  defineConfig(async () => conflict);
  // @ts-expect-error a single binding cannot specify two protocols.
  defineConfig(local({ orders: { postgres: 5432, mysql: 3306 } }));
  defineConfig({
    environments: {
      local: { services: { orders: { postgres: 5432 } } },
      production: {
        via: "aws-production",
        services: {
          orders: { postgres: { rdsCluster: "orders", endpoint: "reader" } },
          api: {
            http: "https://api.internal",
            public: true,
            hostname: "api.example.com",
            publisherAddresses: true,
          },
          cluster: { kubernetes: { eks: "production" } },
        },
      },
    },
  });
  defineConfig({
    environments: { cloud: { via: "office", services: { web: { http: { app: true } } } } },
  });
  // @ts-expect-error local is client-side and has no server reachability.
  defineConfig({ environments: { local: { public: true } } });
  // @ts-expect-error remote reachability must be explicit on individual service bindings.
  defineConfig({ environments: { production: { via: "office", public: true } } });
  const globalPrivate = { environments: { production: { via: "office", public: false } } } as const;
  // @ts-expect-error even inferred false is not a supported deployment-wide default.
  defineConfig(globalPrivate);
  const infrastructure = {
    environments: { cloud: { via: "office", description: "db", type: "self-hosted" } },
  } as const;
  // @ts-expect-error inferred infrastructure settings are rejected.
  defineConfig(infrastructure);
  const aws = {
    environments: { production: { via: "office", aws: { replicas: 2, vpcId: "vpc-12345678" } } },
  } as const;
  // @ts-expect-error inferred AWS settings are rejected too.
  defineConfig(aws);
  // @ts-expect-error fresh AWS settings are rejected.
  defineConfig({ environments: { production: { via: "office", aws: {} } } });
});

test("path selection uses the two supported preferences", () => {
  defineConfig({ pathSelection: "auto" });
  defineConfig({ pathSelection: "prefer-direct" });
  // @ts-expect-error path selection does not accept earlier proposal names.
  defineConfig({ pathSelection: "direct-first" });
});

test("saved services select exposure independently of protocol and placement", () => {
  const project = defineConfig({
    environments: {
      production: {
        via: "office",
        services: {
          api: { http: { address: "http://app.internal:3000" }, public: true },
          db: { postgres: { address: "db.internal:5432" }, public: false },
        },
      },
    },
  });
  expectTypeOf(project.environments.production.services.api.public).toEqualTypeOf<true>();
  expectTypeOf(project.environments.production.services.db.public).toEqualTypeOf<false>();
  const app = defineConfig({
    environments: {
      local: {
        services: {
          app: { http: { app: true }, public: true },
          db: { postgres: { address: 5432 }, public: false },
        },
      },
    },
  });
  expectTypeOf(app.environments.local.services.app.public).toEqualTypeOf<true>();
  // @ts-expect-error publicURL is removed, even alongside explicit reachability.
  defineConfig({
    environments: {
      local: { services: { app: { http: { app: true }, public: true, publicURL: {} } } },
    },
  });
});

test("editor recovery does not accept incomplete targets or extra arguments", () => {
  const incomplete = {
    environments: {
      local: { services: { accounts: { http: { app: true }, public: true, htt: true } } },
    },
  } as const;
  // @ts-expect-error an unfinished property is still an invalid config.
  defineConfig(incomplete);
  // @ts-expect-error synchronous factories retain target validation.
  defineConfig(() => incomplete);
  // @ts-expect-error asynchronous factories retain target validation.
  defineConfig(async () => incomplete);
  // @ts-expect-error promise-returning factories retain target validation.
  defineConfig(() => Promise.resolve(incomplete));
  // @ts-expect-error a second argument cannot select the editor recovery overload.
  defineConfig(incomplete, undefined);
  // @ts-expect-error valid configs still accept only one argument.
  defineConfig({}, undefined);
});

const config = defineConfig({
  inspection: { mode: "summary", retention: "24h", maxBytes: "64MiB" },
  environments: {
    local: {
      services: {
        web: {
          http: {
            app: true,
            requestBodyIdleTimeout: "45s",
            cache: { enabled: true, maxBytes: 33554432, maxEntryBytes: 1048576, maxEntries: 1024 },
            access: { ip: ["192.0.2.0/24"] },
            limits: { total: 100, concurrency: 5, rate: { count: 10, per: "1m", burst: 3 } },
            open: true,
            readiness: { path: "/health" },
            paths: { "/api": "api", "/v1": { service: "api", stripPrefix: true } },
          },
          public: true,
          hostname: "web.example.test",
          domain: "example.test",
          ephemeral: false,
          requirePostQuantum: true,
          traffic: {
            connections: 8,
            rate: 5,
            ratePer: "1s",
            burst: 10,
            uploadBytes: 1048576,
            downloadBytes: 2097152,
          },
        },
        api: {
          http: { address: "https://localhost:4000", tls: { ca: "system", hostname: "localhost" } },
          name: "api-preview",
          public: true,
        },
        db: { postgres: { compose: "db", port: 5432, tls: {} } },
        cache: { tcp: { docker: "shop-cache", port: 6379 }, name: "shared-cache" },
      },
    },
  },
  aliases: { review: { service: "web" } },
  webhooks: { payments: { service: "api", path: "/hooks/payments", provider: "stripe" } },
});

test("configuration preserves service, target, name, and path literals", () => {
  expectTypeOf(config.environments.local.services.db.postgres.compose).toEqualTypeOf<"db">();
  expectTypeOf(config.environments.local.services.cache.name).toEqualTypeOf<"shared-cache">();
  expectTypeOf(config.environments.local.services.api.name).toEqualTypeOf<"api-preview">();
  expectTypeOf(config.environments.local.services.api.public).toEqualTypeOf<true>();
  expectTypeOf(config.environments.local.services.web.hostname).toEqualTypeOf<"web.example.test">();
  expectTypeOf(config.environments.local.services.web.requirePostQuantum).toEqualTypeOf<true>();
  expectTypeOf(config.environments.local.services.web.http.paths["/api"]).toEqualTypeOf<"api">();
});

export const factory = defineConfig(async ({ worktree, project, env, cwd }) => ({
  environments: {
    local: {
      services: {
        web: { http: { app: true, paths: { "/api": "api" } }, public: true },
        api: {
          http: { app: true },
          name: `${env.USER ?? "user"}-${worktree.label.id}-${cwd.length}-${project.relativeDirectory.length}`,
        },
      },
    },
  },
  aliases: { review: { service: "web" } },
}));
export const literalAddressFactory = defineConfig(() =>
  local({ web: { http: { address: 3000 } } }),
);
export const literalAsyncAddressFactory = defineConfig(async () =>
  local({ web: { http: { address: 3000 } }, db: { tcp: { address: 5432 } } }),
);
export const addressFactory = defineConfig(({ worktree }) => ({
  inspection: { mode: "summary", retention: "24h", maxBytes: "64MiB" },
  environments: {
    local: {
      services: {
        web: {
          http: {
            address: 3000,
            access: { ip: ["192.0.2.0/24"] },
            limits: { rate: { count: 5, per: "1m" } },
            paths: { "/api": { service: "api", stripPrefix: true } },
          },
          public: true,
        },
        api: { http: { app: true }, public: true, name: worktree.label.id },
        db: { tcp: { address: 5432 } },
      },
    },
  },
  aliases: { review: { service: "web" } },
  webhooks: { payments: { service: "api", path: "/hooks/payments", provider: "stripe" } },
}));
export const asyncAddressFactory = defineConfig(async ({ worktree }) => ({
  environments: {
    local: {
      services: {
        web: {
          http: { address: 3000, access: { ip: ["192.0.2.0/24"] }, paths: { "/api": "api" } },
          public: true,
        },
        api: { http: { app: true }, public: true, name: worktree.label.id },
        db: { tcp: { compose: "db", port: 5432 } },
        cache: { tcp: { docker: "cache", port: 6379 }, name: "cache" },
      },
    },
  },
  aliases: { review: { service: "web" } },
  webhooks: { payments: { service: "api", path: "/hooks/payments", provider: "stripe" } },
}));
declare const literalAddressResult: Awaited<ReturnType<typeof literalAddressFactory>>;
declare const literalAsyncAddressResult: Awaited<ReturnType<typeof literalAsyncAddressFactory>>;
declare const addressFactoryResult: Awaited<ReturnType<typeof addressFactory>>;
declare const asyncAddressFactoryResult: Awaited<ReturnType<typeof asyncAddressFactory>>;
test("sync and async factories preserve literal discriminants without casts", () => {
  expectTypeOf(
    literalAddressResult.environments.local.services.web.http.address,
  ).toEqualTypeOf<3000>();
  expectTypeOf(
    literalAsyncAddressResult.environments.local.services.web.http.address,
  ).toEqualTypeOf<3000>();
  expectTypeOf(
    literalAsyncAddressResult.environments.local.services.db.tcp.address,
  ).toEqualTypeOf<5432>();
  expectTypeOf(
    addressFactoryResult.environments.local.services.web.http.address,
  ).toEqualTypeOf<3000>();
  expectTypeOf(
    addressFactoryResult.environments.local.services.db.tcp.address,
  ).toEqualTypeOf<5432>();
  expectTypeOf(
    addressFactoryResult.environments.local.services.web.http.paths["/api"].service,
  ).toEqualTypeOf<"api">();
  expectTypeOf(
    asyncAddressFactoryResult.environments.local.services.web.http.address,
  ).toEqualTypeOf<3000>();
  expectTypeOf(
    asyncAddressFactoryResult.environments.local.services.db.tcp.compose,
  ).toEqualTypeOf<"db">();
  expectTypeOf(
    asyncAddressFactoryResult.environments.local.services.cache.tcp.docker,
  ).toEqualTypeOf<"cache">();
  expectTypeOf(
    asyncAddressFactoryResult.environments.local.services.db.tcp.port,
  ).toEqualTypeOf<5432>();
  expectTypeOf(asyncAddressFactoryResult.aliases.review.service).toEqualTypeOf<"web">();
});

test("duration and byte-size values require their units", () => {
  assertType<TnlRatePeriod>("1h30m");
  assertType<TnlRatePeriod>("1h2m3s4ms");
  assertType<TnlByteSize>("1024KiB");
  // @ts-expect-error duration units are required.
  "minute" satisfies TnlRatePeriod;
  // @ts-expect-error byte sizes use whole binary units.
  "1.5MB" satisfies TnlByteSize;
});
declare const context: TnlConfigContext;
declare const services: NonNullable<
  NonNullable<NonNullable<TnlConfig["environments"]>[string]>["services"]
>;
test("configuration context and arbitrary service lookups preserve absence", () => {
  expectTypeOf(context.env.ARBITRARY).toEqualTypeOf<string | undefined>();
  expectTypeOf(context.worktree.label.checkout).toEqualTypeOf<string | undefined>();
  expectTypeOf(context.project.relativeDirectory).toEqualTypeOf<string>();
  // @ts-expect-error arbitrary service keys may be absent.
  services.arbitrary.http satisfies unknown;
  assert(services.arbitrary !== undefined);
  assertType<unknown>(services.arbitrary.http);
});

test("configuration enforces service ownership and references for literals and factories", () => {
  defineConfig({
    environments: {
      local: {
        services: {
          web: {
            http: {
              app: true,
              access: { mode: "restricted", ip: ["192.0.2.1"] },
              limits: { total: 100 },
            },
            public: true,
          },
        },
      },
      production: {
        via: "office",
        services: {
          web: {
            http: {
              address: "http://web.internal:3000",
              access: { mode: "restricted", ip: ["192.0.2.1"] },
              limits: { total: 100 },
            },
            public: true,
          },
        },
      },
    },
  });
  // @ts-expect-error HTTP policy cannot revive the removed publicURL wrapper.
  defineConfig({
    environments: {
      local: { services: { web: { http: { app: true, access: "restricted" }, publicURL: {} } } },
    },
  });
  defineConfig({
    environments: {
      production: {
        via: "office",
        services: {
          web: { http: { app: true }, public: true },
          api: {
            http: { address: "https://api.internal:8443", tls: {}, access: "anonymous" },
            public: true,
          },
        },
      },
    },
  });
  defineConfig({
    environments: {
      production: { via: "office", services: { web: { http: { app: true }, ephemeral: true } } },
    },
  });
  defineConfig({
    environments: {
      production: {
        via: "office",
        services: { web: { http: { app: true, access: "restricted" }, public: true } },
      },
    },
  });
  // @ts-expect-error service-owned target definitions have been replaced.
  defineConfig({ services: { web: { target: { type: "app" } } } });
  // @ts-expect-error public service directories are removed.
  ({ services: { web: { directory: "apps/web" } } }) satisfies TnlConfig;
  // @ts-expect-error root publication settings have been removed.
  ({ publish: { target: 3000 } }) satisfies TnlConfig;
  // @ts-expect-error readiness belongs in a binding's HTTP settings.
  ({ readiness: { path: "/" } }) satisfies TnlConfig;
  // @ts-expect-error flat limits have been removed.
  ({ publicURL: { limits: { requests: 3 } } }) satisfies TnlConfig;
  // @ts-expect-error browser opening belongs in a binding's HTTP settings.
  ({ publicURL: { open: true } }) satisfies TnlConfig;
  defineConfig(
    // @ts-expect-error HTTP limits use duration-literal periods.
    local({ web: { http: { app: true, limits: { rate: { count: 1, per: "minute" } } } } }),
  );
  defineConfig(
    // @ts-expect-error body idle timeouts require duration-literal units.
    local({ web: { http: { app: true, requestBodyIdleTimeout: "minute" } } }),
  );
  defineConfig(
    // @ts-expect-error numeric body idle timeouts are not durations.
    local({ web: { http: { app: true, requestBodyIdleTimeout: 30 } } }),
  );
  // @ts-expect-error combined byte totals are removed.
  defineConfig(local({ web: { http: { app: true }, traffic: { totalBytes: 1024 } } }));
  defineConfig(
    // @ts-expect-error combined byte rates are removed.
    local({ web: { http: { app: true }, traffic: { rate: { bytes: 1024, per: "1s" } } } }),
  );
  // @ts-expect-error version is implicit for TypeScript configuration.
  defineConfig({ version: 1 });
  // @ts-expect-error daemon configuration is static-only.
  defineConfig({ tnld: { role: "relay" } });

  const mixedApp = local({ web: { http: { app: true, address: 3000 } } });
  // @ts-expect-error app targets cannot contain addresses, including non-fresh objects.
  mixedApp satisfies TnlConfig;
  // @ts-expect-error app targets cannot contain addresses.
  defineConfig(mixedApp);
  // @ts-expect-error synchronous factory variants remain disjoint.
  defineConfig(() => mixedApp);
  // @ts-expect-error asynchronous factory variants remain disjoint.
  defineConfig(async () => mixedApp);
  const mixedAddress = local({ web: { http: { address: 3000, docker: "web" } } });
  // @ts-expect-error address targets cannot contain Docker fields.
  mixedAddress satisfies TnlConfig;
  // @ts-expect-error inferred address targets remain disjoint.
  defineConfig(mixedAddress);
  // @ts-expect-error synchronous address factories remain disjoint.
  defineConfig(() => mixedAddress);
  // @ts-expect-error asynchronous address factories remain disjoint.
  defineConfig(async () => mixedAddress);
  const mixedCompose = local({
    web: {
      http: { project: "shop", file: "compose.yml", compose: "web", port: 3000, docker: "web" },
    },
  });
  // @ts-expect-error Compose targets cannot contain Docker fields.
  mixedCompose satisfies TnlConfig;
  // @ts-expect-error inferred Compose targets remain disjoint.
  defineConfig(mixedCompose);
  // @ts-expect-error synchronous Compose factories remain disjoint.
  defineConfig(() => mixedCompose);
  // @ts-expect-error asynchronous Compose factories remain disjoint.
  defineConfig(async () => mixedCompose);
  const mixedDocker = local({ db: { tcp: { docker: "db", port: 3306, address: "db:3306" } } });
  // @ts-expect-error Docker targets cannot contain addresses.
  mixedDocker satisfies TnlConfig;
  // @ts-expect-error inferred Docker targets remain disjoint.
  defineConfig(mixedDocker);
  // @ts-expect-error synchronous Docker factories remain disjoint.
  defineConfig(() => mixedDocker);
  // @ts-expect-error asynchronous Docker factories remain disjoint.
  defineConfig(async () => mixedDocker);
  // @ts-expect-error Compose discovery requires a private port.
  local({ db: { http: { compose: "db" } } }) satisfies TnlConfig;
  // @ts-expect-error Docker discovery requires a private port.
  local({ db: { http: { docker: "db" } } }) satisfies TnlConfig;
  // @ts-expect-error private TLS never accepts visitor passthrough.
  local({ web: { http: { address: 3000, tls: { passthrough: true } } } }) satisfies TnlConfig;
  // @ts-expect-error target configuration cannot contain application authentication.
  local({ api: { http: { address: "https://api.example" }, auth: {} } }) satisfies TnlConfig;
  const duplicatedPublicName = local({
    web: { http: { app: true }, name: "site", publicURL: { name: "other", access: "anonymous" } },
  });
  // @ts-expect-error removed wrappers are rejected on spread objects.
  defineConfig({ ...duplicatedPublicName });
  // @ts-expect-error inferred public names are checked.
  defineConfig(duplicatedPublicName);
  // @ts-expect-error factory public names are checked.
  defineConfig(() => duplicatedPublicName);
  const publicPool = local({
    web: { http: { app: true }, publicURL: { publisherPool: true, access: "anonymous" } },
  });
  // @ts-expect-error factories reject removed wrappers and their former settings.
  defineConfig(() => publicPool);
  // @ts-expect-error inferred pool settings are rejected.
  defineConfig(publicPool);

  // @ts-expect-error service declarations belong to an environment.
  defineConfig({ services: { db: { protocol: "tcp" } } });
  defineConfig(local({ db: { postgres: { address: 5432 } } }));
  defineConfig(local({ db: { tcp: { address: 5432, tls: {} } } }));
  defineConfig(local({ db: { tcp: { address: 5432 }, name: "database" } }));
  // @ts-expect-error saved endpoint names are strings.
  defineConfig(local({ db: { tcp: { address: 5432 }, name: 42 } }));
  const tcpApp = local({ db: { tcp: { app: true } } });
  // @ts-expect-error TCP bindings cannot use app discovery.
  defineConfig(tcpApp);
  // @ts-expect-error sync factories retain protocol boundaries.
  defineConfig(() => tcpApp);
  // @ts-expect-error async factories retain protocol boundaries.
  defineConfig(async () => tcpApp);
  const missingTCPTarget = local({ db: { tcp: {} } });
  // @ts-expect-error a selected TCP binding needs a target.
  defineConfig(missingTCPTarget);
  // @ts-expect-error sync factories require selected targets.
  defineConfig(() => missingTCPTarget);
  // @ts-expect-error async factories require selected targets.
  defineConfig(async () => missingTCPTarget);
  const tcpHTTP = local({ db: { tcp: { address: 5432, open: true } } });
  // @ts-expect-error TCP bindings cannot use HTTP settings.
  defineConfig(tcpHTTP);
  // @ts-expect-error sync factories retain HTTP boundaries.
  defineConfig(() => tcpHTTP);
  // @ts-expect-error async factories retain HTTP boundaries.
  defineConfig(async () => tcpHTTP);
  const tcpPublicURL = local({
    db: { tcp: { address: 5432 }, publicURL: { hostname: "db.example" } },
  });
  // @ts-expect-error TCP bindings also reject the removed wrapper.
  defineConfig(tcpPublicURL);

  const known = {
    ...local({
      api: { http: { app: true } },
      web: { http: { app: true, paths: { "/api": "api" } }, public: true },
    }),
    aliases: { review: { service: "web" } },
  } satisfies TnlConfigForServices<"api" | "web">;
  assertType<TnlConfigForServices<"api" | "web">>(known);
  // @ts-expect-error aliases name existing services.
  defineConfig({ ...local({ api: { http: 3000 } }), aliases: { review: { service: "missing" } } });
  // @ts-expect-error sync factory aliases retain service names.
  defineConfig(() => ({
    ...local({ api: { http: 3000 } }),
    aliases: { review: { service: "missing" } },
  }));
  const missingMount = local({
    web: { http: { app: true, paths: { "/api": "missing" } } },
    api: { http: { app: true } },
  });
  // @ts-expect-error path mounts name existing bindings.
  defineConfig(missingMount);
  const missingObjectMount = local({
    web: { http: { app: true, paths: { "/api": { service: "missing" } } } },
    api: { http: { app: true } },
  });
  // @ts-expect-error object mounts name existing bindings.
  defineConfig(missingObjectMount);
  // @ts-expect-error services cannot mount themselves.
  defineConfig(local({ api: { http: { app: true, paths: { "/api": "api" } } } }));
  // @ts-expect-error async factories retain mount references.
  defineConfig(async () =>
    local({
      api: { http: { app: true } },
      web: { http: { app: true, paths: { "/api": "missing" } } },
    }),
  );
  const tcpAlias = {
    ...local({ db: { tcp: { address: 5432 } } }),
    aliases: { review: { service: "db" } },
  } as const;
  // @ts-expect-error aliases select HTTP services.
  defineConfig(tcpAlias);
  // @ts-expect-error sync alias factories retain protocols.
  defineConfig(() => tcpAlias);
  // @ts-expect-error async alias factories retain protocols.
  defineConfig(async () => tcpAlias);
  const tcpWebhook = {
    ...local({ db: { tcp: { address: 5432 } } }),
    webhooks: { hook: { service: "db", path: "/hook", provider: "custom" } },
  } as const;
  // @ts-expect-error webhook receivers are HTTP services.
  defineConfig(tcpWebhook);
  // @ts-expect-error sync webhook factories retain protocols.
  defineConfig(() => tcpWebhook);
  // @ts-expect-error async webhook factories retain protocols.
  defineConfig(async () => tcpWebhook);
  const tcpMount = local({
    web: { http: { app: true, paths: { "/db": "db" } } },
    db: { tcp: { address: 5432 } },
  });
  // @ts-expect-error mounts select HTTP services.
  defineConfig(tcpMount);
  // @ts-expect-error sync mount factories retain protocols.
  defineConfig(() => tcpMount);
  // @ts-expect-error async mount factories retain protocols.
  defineConfig(async () => tcpMount);
  const tcpObjectMount = local({
    web: { http: { app: true, paths: { "/db": { service: "db" } } } },
    db: { tcp: { address: 5432 } },
  });
  // @ts-expect-error object mounts select HTTP services.
  defineConfig(tcpObjectMount);
  // @ts-expect-error sync object mount factories retain protocols.
  defineConfig(() => tcpObjectMount);
  // @ts-expect-error async object mount factories retain protocols.
  defineConfig(async () => tcpObjectMount);
  const unnamedTCPWebhook = {
    ...tcpWebhook,
    webhooks: { hook: { service: "", path: "/hook", provider: "custom" } },
  } as const;
  // @ts-expect-error TCP declarations do not create unnamed HTTP receivers.
  defineConfig(unnamedTCPWebhook);
  // @ts-expect-error sync factories cannot create unnamed receivers.
  defineConfig(() => unnamedTCPWebhook);
  // @ts-expect-error async factories cannot create unnamed receivers.
  defineConfig(async () => unnamedTCPWebhook);
  const unnamedWebhook = {
    webhooks: { hook: { service: "", path: "/hook", provider: "custom" } },
  } as const;
  // @ts-expect-error receivers require a named local HTTP binding.
  defineConfig(unnamedWebhook);
  // @ts-expect-error sync factories require a named local HTTP binding.
  defineConfig(() => unnamedWebhook);
  // @ts-expect-error async factories require a named local HTTP binding.
  defineConfig(async () => unnamedWebhook);
  const privateAlias = {
    ...local({ web: { http: { app: true } } }),
    aliases: { review: { service: "web" } },
  } as const;
  // aliases have their own endpoint and visitor policy; the source can stay private.
  defineConfig(privateAlias);
  defineConfig(() => privateAlias);
  defineConfig(async () => privateAlias);
  const privateWebhook = {
    ...local({ api: { http: { app: true } } }),
    webhooks: { hook: { service: "api", path: "/hook", provider: "custom" } },
  } as const;
  // the webhook endpoint does not expose the source service's other paths.
  defineConfig(privateWebhook);
  const remote = {
    environments: {
      cloud: {
        via: "office",
        services: { web: { http: { address: 3000 } }, api: { http: { address: 4000 } } },
      },
    },
  } as const;
  // @ts-expect-error remote assignments cannot honor local readiness.
  defineConfig({
    ...remote,
    environments: {
      cloud: {
        via: "office",
        services: { web: { http: { address: 3000, readiness: { path: "/health" } } } },
      },
    },
  });
  // @ts-expect-error remote assignments cannot honor local mounts.
  defineConfig({
    ...remote,
    environments: {
      cloud: {
        via: "office",
        services: {
          web: { http: { address: 3000, paths: { "/api": "api" } } },
          api: { http: { address: 4000 } },
        },
      },
    },
  });
  // @ts-expect-error remote bindings are not local alias entries.
  defineConfig({ ...remote, aliases: { review: { service: "web" } } });

  defineConfig({
    environments: {
      production: {
        via: "office",
        services: {
          cluster: { kubernetes: { eks: "development", region: "us-east-1" } },
          db: { postgres: { rdsCluster: "orders", region: "us-east-1", endpoint: "reader" } },
        },
      },
    },
    workloads: {
      deploy: {
        environment: "production",
        github: { workflow: ".github/workflows/deploy.yml", branch: "main", events: ["push"] },
        services: ["cluster", "db"],
        maxDuration: "1h",
      },
    },
  });
  const wrongEKSProtocol = local({
    cluster: { http: { eks: "development", region: "us-east-1" } },
  });
  // @ts-expect-error EKS targets require the Kubernetes protocol.
  defineConfig(wrongEKSProtocol);
  const instanceReader = local({
    db: { postgres: { rdsInstance: "orders", region: "us-east-1", endpoint: "reader" } },
  });
  // @ts-expect-error RDS reader endpoints require a cluster.
  defineConfig(instanceReader);
  ({
    // @ts-expect-error existing sshd services use opaque TCP.
    environments: { local: { services: { shell: { ssh: "localhost:22" } } } },
  }) satisfies TnlConfig;
  // @ts-expect-error workloads select bindings in their exact environment.
  defineConfig({
    ...remote,
    workloads: { ci: { environment: "cloud", fly: { app: "web" }, services: ["missing"] } },
  });
  const missingDeployment = {
    ...remote,
    workloads: { ci: { environment: "missing", fly: { app: "web" }, services: ["web"] } },
  } as const;
  // @ts-expect-error deployment selectors must exist.
  defineConfig(missingDeployment);
  const localWorkload = {
    ...local({ web: { http: { app: true } }, explicit: { http: { app: true } } }),
    workloads: { ci: { environment: "local", fly: { app: "web" }, services: ["web", "explicit"] } },
  } as const;
  // @ts-expect-error provider workloads cannot select local bindings.
  defineConfig(localWorkload);
  // @ts-expect-error sync factories cannot select local workload bindings.
  defineConfig(() => localWorkload);
  // @ts-expect-error async factories cannot select local workload bindings.
  defineConfig(async () => localWorkload);

  defineConfig({
    environments: {
      production: {
        via: "office",
        services: {
          inventory: { http: { address: 3000 } },
          models: { postgres: { address: "localhost:5432" } },
        },
      },
    },
    workloads: {
      storefront: {
        environment: "production",
        vercel: { team: "acme", project: "store", environment: "production" },
        services: ["inventory", "models"],
      },
      machine: { environment: "production", fly: { app: "store" }, services: ["inventory"] },
      worker: {
        environment: "production",
        oidc: { issuer: "https://issuer.example", claims: { sub: "service:store" } },
        token: { file: "/run/provider/token" },
        services: ["models"],
      },
      cloud: {
        environment: "production",
        google: { serviceAccount: "orders@project.iam.gserviceaccount.com" },
        services: ["models"],
      },
      pod: {
        environment: "production",
        kubernetes: { serviceAccount: "orders", namespace: "production" },
        services: ["models"],
      },
      gitlab: {
        environment: "production",
        gitlab: { project: "shop/storefront", pipelineSource: "push" },
        services: ["models"],
      },
    },
  });
  ({
    workloads: {
      mixed: {
        environment: "production",
        github: { workflow: ".github/workflows/test.yml" },
        // @ts-expect-error a workload selects exactly one provider.
        fly: { app: "worker" },
        services: ["db"],
      },
      // @ts-expect-error a provider block is required.
      missing: { environment: "production", services: ["db"] },
      old: {
        environment: "production",
        // @ts-expect-error provider blocks replace the old discriminator.
        provider: "fly",
        fly: { app: "worker" },
        services: ["db"],
      },
      refs: {
        environment: "production",
        github: {
          workflow: ".github/workflows/test.yml",
          branch: "main",
          // @ts-expect-error branch and tag are mutually exclusive.
          tag: "v1",
        },
        services: ["db"],
      },
      gitlabRefs: {
        environment: "production",
        gitlab: {
          branch: "main",
          // @ts-expect-error GitLab branch and tag are mutually exclusive.
          tag: "v1",
        },
        services: ["db"],
      },
      gitlabSource: {
        environment: "production",
        gitlab: {
          // @ts-expect-error GitLab sources are exact known values.
          pipelineSource: "*",
        },
        services: ["db"],
      },
      gitlabDefaults: { environment: "production", gitlab: {}, services: ["db"] },
      sources: {
        environment: "production",
        fly: { app: "worker" },
        token: {
          file: "/run/token",
          // @ts-expect-error token file and environment sources are mutually exclusive.
          env: "TOKEN",
        },
        services: ["db"],
      },
      defaults: {
        environment: "production",
        github: { workflow: ".github/workflows/test.yml" },
        token: { env: "TOKEN" },
        services: ["db"],
      },
    },
  }) satisfies TnlConfig;
  defineConfig({ ...config, inspection: { maxBytes: "1GiB" } });
  // @ts-expect-error TLS belongs on a binding, not a declaration.
  ({ services: { db: { protocol: "tcp", tls: { ca: "system" } } } }) satisfies TnlConfig;
});
