import type { TnlConfig, TnlConfigInput, TnlConfigContext } from "./config.gen.js";

export type * from "./config.gen.js";

type Field<Value, Key extends PropertyKey, Fallback = never> = Key extends keyof Value
  ? NonNullable<Value[Key]>
  : Fallback;
type Environments<Config> = Field<Config, "environments", {}>;
type Services<Config, Env extends PropertyKey> = Field<
  Field<Environments<Config>, Env>,
  "services",
  {}
>;
type HTTPNames<Config> = Extract<
  {
    [Name in keyof Services<Config, "local">]: Field<Services<Config, "local">, Name> extends {
      http: unknown;
    }
      ? Name
      : never;
  }[keyof Services<Config, "local">],
  string
>;
type Reference<Names extends string> = { readonly service: Names };
type Keys<Value> = Value extends unknown ? keyof Value : never;
type Protocols<Config, Name extends PropertyKey> = {
  [Env in keyof Environments<Config>]: Extract<
    Keys<Field<Services<Config, Env>, Name>>,
    TnlProtocol
  >;
}[keyof Environments<Config>];
type CheckedTarget<Config, Env, Name, Protocol extends TnlProtocol, Target> = Target extends object
  ? {
      [Key in keyof Target]: Key extends Exclude<
        Keys<Extract<TnlServiceConfig[Protocol], object>>,
        Env extends "local" ? never : "readiness" | "paths" | "open" | "compose" | "docker"
      >
        ? Key extends "paths"
          ? {
              [Prefix in keyof Target[Key]]: Target[Key][Prefix] extends string
                ? Exclude<HTTPNames<Config>, Name>
                : Reference<Exclude<HTTPNames<Config>, Name>>;
            }
          : Target[Key]
        : never;
    } & (Env extends "local"
      ? Target extends { rdsInstance: unknown } | { rdsCluster: unknown } | { eks: unknown }
        ? { region: string }
        : unknown
      : unknown)
  : Target;

type CheckedBinding<Config, Env, Name extends PropertyKey, Binding> = {
  [Key in keyof Binding]: Key extends TnlProtocol
    ? [Protocols<Config, Name>] extends [Key]
      ? CheckedTarget<Config, Env, Name, Key, Binding[Key]>
      : never
    : Key extends Keys<TnlServiceConfig>
      ? Binding[Key]
      : never;
} & (Binding extends { publisherAddresses: true }
  ? Env extends "local"
    ? never
    : { http: unknown; public: true; hostname: string }
  : unknown);

type CheckedEnvironment<Config, Env, Value> = {
  [Key in keyof Value]: Key extends "services"
    ? { [Name in keyof Value[Key]]: CheckedBinding<Config, Env, Name, Value[Key][Name]> }
    : Key extends (Env extends "local" ? "preferredRegions" : keyof Environment)
      ? Value[Key]
      : never;
} & (Env extends "local" ? unknown : { via: string });

type TargetReferences<Config> = { [Key in Exclude<keyof Config, keyof TnlConfig>]: never } & {
  [Key in keyof Config as Key extends "environments" ? Key : never]: {
    [Env in keyof Config[Key]]: CheckedEnvironment<Config, Env, Config[Key][Env]>;
  };
} & {
  [Key in keyof Config as Key extends "workloads" ? Key : never]: {
    [Name in keyof Config[Key]]: {
      environment: Exclude<keyof Environments<Config>, "local">;
      services: readonly Extract<
        keyof Services<Config, Field<Config[Key][Name], "environment"> & PropertyKey>,
        string
      >[];
    };
  };
} & {
  [Key in keyof Config as Key extends "aliases" | "webhooks" ? Key : never]: {
    [Name in keyof Config[Key]]: Reference<HTTPNames<Config>> & {
      [
        Extra in Exclude<keyof Config[Key][Name], keyof (Key extends "aliases" ? Alias : Webhook)>
      ]: never;
    };
  };
};

type Environment = NonNullable<NonNullable<TnlConfig["environments"]>[string]>;
export type TnlServiceConfig = NonNullable<NonNullable<Environment["services"]>[string]>;
export type TnlProtocol = "http" | "tcp" | "postgres" | "mysql" | "kubernetes";
export type TnlServiceTarget = NonNullable<TnlServiceConfig[TnlProtocol]>;
type Alias = NonNullable<NonNullable<TnlConfig["aliases"]>[string]>;
type Webhook = NonNullable<NonNullable<TnlConfig["webhooks"]>[string]>;
type WorkloadForNames<Policy, Names extends string> = Policy extends unknown
  ? Omit<Policy, "services"> & { services: NoInfer<Names>[] }
  : never;

/** use stable service keys when a factory cannot infer them from a literal. */
export type TnlConfigForServices<Names extends string> = Omit<
  TnlConfig,
  "environments" | "aliases" | "webhooks" | "workloads"
> & {
  environments?: Record<
    string,
    Omit<Environment, "services"> & { services?: Partial<Record<NoInfer<Names>, TnlServiceConfig>> }
  >;
  aliases?: Record<string, Omit<Alias, "service"> & { service: NoInfer<Names> }>;
  webhooks?: Record<
    string,
    Omit<Webhook, "service"> & { service: NoInfer<[Names] extends [never] ? "" : Names> }
  >;
  workloads?: Record<
    string,
    WorkloadForNames<NonNullable<NonNullable<TnlConfig["workloads"]>[string]>, Names>
  >;
};

/** check references within an environment and protocols across environments. */
// keep editor context when neither validated overload matches an unfinished config.
// the required never argument prevents this recovery overload from accepting calls.
export function defineConfig(config: TnlConfigInput, invalidConfiguration: never): TnlConfigInput;
export function defineConfig<const Config extends TnlConfig>(
  config: ((context: TnlConfigContext) => Config | Promise<Config>) &
    NoInfer<[Config] extends [TargetReferences<Config>] ? unknown : never>,
): (context: TnlConfigContext) => Config | Promise<Config>;
export function defineConfig<const Config extends TnlConfig>(
  // factories must use the return-shape overload, not infer an empty object.
  config: Config &
    NoInfer<[Config] extends [TargetReferences<Config>] ? unknown : never> & {
      readonly call?: never;
    },
): Config;
export function defineConfig(config: TnlConfigInput): TnlConfigInput {
  return config;
}
