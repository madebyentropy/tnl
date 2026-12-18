# architecture

tnl connects visitors to apps and services running elsewhere. Control decides
who may publish and connect. Ingress, relays, and direct UDP paths carry traffic.
The publisher connects it to the target.

This is the repository map. See [contributing](contributing.md) for commands,
[AGENTS.md](AGENTS.md) for rules, and [tnl.dev/docs](https://tnl.dev/docs) for
product and operator guides.

## how an app publishes a service

The SDK reports the listener its app opened. The local `tnl` process registers
it and starts publishing:

```text
app + SDK              local tnl                control
    |-- bound listener -->|                        |
    |<-- registered ------|                        |
    |                     |-- create service run ->|
    |                     |<-- run + assignments --|
    |-- renew ownership ->|                        |
```

Registration is not readiness. The publisher still needs permission, a
certificate, and ready publisher connections. A public endpoint also needs
ingress and DNS; connector access can be ready first.

The SDK renews ownership while the app runs. `publisher/app` stops an old
publication before replacing it. `publisher/local` runs that manager and the
local API. All protocols use the same service-run code.

On a paired host, `publisher/deployment` registers a fresh process for a
native SDK and watches its selected environment. `publisher/local` serves a
private app API for that process. Only HTTP services declared with `app: true`
can use its listeners. `tnl publisher serve` handles the other targets.
Both paths use the assignment's certificate store.

Browser and Cloudflare handlers use the same `publisher/deployment` process
in Go/Wasm. The application backend checks each registration and renewal
before `tnl.AppAuthorizer` countersigns it on a paired host. The installation
key stays on that host. The process key stays in the running Wasm instance.

```text
browser or Worker       app backend on paired host       control
       |-- signed registration -->|                         |
       |<-- host signature -------|                         |
       |-- registration with both signatures -------------->|
       |<-- process lease and one environment assignment ---|
```

## how visitors reach the app

Here is the relay path for a public endpoint:

```text
visitor        ingress         relay           tnl          target
   |-- TLS ------>|              |              |             |
   |              |-- TLS ------>|              |             |
   |              |              |-- TLS ------>|             |
   |              |              |              |-- request ->|
   |              |              |              |<- response -|
   |              |              |<-- TLS ------|             |
   |              |<-- TLS ------|              |             |
   |<-- TLS ------|              |              |             |
```

Each TLS arrow carries bytes from the same visitor connection. Visitor TLS ends
at the publisher. A TLS target gets a separate connection with its own trust
settings.

Ingress may retry admission before sending the first visitor byte. After that
byte, it never recreates the visitor stream or connects to another publisher.
Each ingress process run shares one encrypted QUIC peer with each publisher
service run. Every visitor has independent data and completion streams, visitor
TLS, and a target connection. Packets travel through either assigned relay
service's exact connected process, or directly to a native publisher.

The run owns the peer. Closing the first visitor or replacing a connection
through relay A does not close its other visitors. A replacement becomes usable
only after it has allowance for every current visitor. Relay allowance counts
admitted visitors, not reserved bandwidth.

Control distinguishes a run's authority from its connected relays. Losing both
relays can leave an existing peer serving directly or waiting for recovery within
its current deadlines. Revocation, endpoint-policy changes, and expired authority
still close affected visitors. Older endpoints select ordinary forwarding before
peer bootstrap or visitor bytes.
`transport/peer` owns this delivery machinery for ingress and connectors; ingress
admission and publisher visitor policy stay with their existing owners.
Its inner-session setup applies the same TLS policy and stream adoption at both
ends. `transport/muxsession` calculates receive windows from explicit application,
control, and byte budgets; each role still selects its limits and control layout.

`observability` owns request snapshots and exported network-path facts. Each end
selects its outgoing delivery independently; authenticated observations can
therefore report different paths toward and away from the publisher. Peer RTT
and individual hop RTTs remain separate measurements.

For public HTTP, ingress normally prefers runs with a ready relay in its own
region, rotating among them before considering other regions. Control supplies
the connected relay regions and the service's routing setting. Exact publisher
hostnames still select one run; existing visitor connections keep their publisher.

Control also lists the exact public HTTP hostnames that can wake a publisher.
On a cold connection, ingress checks the source IP and pending capacity, asks
control to activate the service, then waits for the normal routing refresh.
The publisher still verifies visitor access. A publisher-specific hostname
never starts compute.

### services through a connector

A local `tnl` connector reaches a service without ingress:

```text
client       tnl connector      relay        publisher       target
   |-- TCP ------>|              |              |              |
   |              |-- encrypted->|-- encrypted->|              |
   |              |-- direct UDP (optional) --->|              |
   |              |              |              |-- request -->|
   |              |              |              |<-- response -|
```

Control authorizes the connection before traffic flows. Relay and direct UDP
carry the same encrypted peer session; changing paths does not replay requests.
Publisher entry addresses select a relay service member. Connector addresses
identify the exact process holding that publisher connection; connectors do not
forward through another relay process.
Public endpoint access starts at ingress and can also use a direct publisher
path. Making an endpoint public does not remove its access rules.

Go, Node, Bun and Python use the same native connector owner. An application
can start `tnl` for a remote environment or borrow the job's private handle.
Only the owner stops the listeners. Local service selection resolves the
configured listener without contacting control.

PostgreSQL records changes to routing and publisher watch inputs in the same
transaction as each edit. Control reads those counters through its existing
pool. A routing refresh still reads the current ingress lease, run deadlines
and connected relays, but can reuse unchanged permission and DNS checks. A
publisher watch only identifies runs to reconcile; the run must still fetch
authorized state. A wait or notice never extends a deadline.

## who decides what

| Component | Owns                                                                                    |
| --------- | --------------------------------------------------------------------------------------- |
| Control   | Permissions, saved records, runs, relay assignments, leases, and certificate approvals. |
| Ingress   | Public visitor connections and forwarding under control's current routing policy.       |
| Relay     | Publisher connections and visitor streams.                                              |
| Publisher | Publications, visitor TLS, and target connections.                                      |
| Connector | Service selection, local listeners, and encrypted connections to publishers.            |

Only control opens the server's PostgreSQL database. It checks permission in the
transaction that changes state. Ingress and relays use control-issued permissions
and leases. `standalone` runs control, ingress, and two logical relay services in
one `tnld` process, still backed by PostgreSQL.

Public control HTTPS can end in `tnld` directly, through a TCP load balancer,
or at a deployment's HTTPS proxy. Native HTTPS uses a mounted certificate or
the shared DNS-01 worker for the exact control hostname. Control replicas share
the encrypted certificate and renewal in PostgreSQL. The public listener and
certificate are separate from the private API used by ingress and relay.

Client state uses SQLite and private files for sessions, keys, certificates,
project records, feedback, and locks. Feedback content stays with the local
publisher; control checks access and authorship. A cached credential is not
proof of current permission.

Publishers use the same `client/state/certificatestore` transitions
with one shared record per assignment and certificate plan. A protected
directory or `client/state/s3certificates` provides conditional writes. Each
process owns its runtime identity. Service TLS private keys stay in the
customer's store.

An installation proves ownership before a team administrator pairs it.
`security/integrationproof` builds and verifies the same signed requests for
the customer and control. AWS confirms the role session and stack or task;
a self-managed host signs with its installation key. Control binds each
process key to the approved installation and returns its current assignments.
An assignment authorizes publication in one environment. `tnl push` resolves
the environment's `via` name to an integration in control. The assignment
follows that integration across renames. Reassigning the environment retires
the old assignment and its service runs.

An integration is a security boundary. Its projects and environments share
the publishers' network access and cloud permissions. Cloud IAM governs
discovery. A manual host and port need no discovery, so network rules must
isolate destinations that projects should not reach.

Registered keys can manage or connect to selected services. They cannot
publish. A temporary HTTP service belongs to the signed-in developer's
namespace. Retrying its invocation recovers the same service; only its
original publisher and namespace grant can clean it up.

`tnl status` reads saved observations. `tnl connect` asks control to select
a service run. A publisher display ID restricts selection to one process;
it also prevents cold starts and automatic handoff to another process.

`deploy/aws` owns the CloudFormation template and its Pulumi and Terraform
wrappers. Project initialization writes those sources offline. A bundled
catalog lets CloudFormation select builds by deployment region. Control reads
regional artifact pins at startup and serves setup downloads from the same
sources. The pairing function reports the stack
to control. Only an authorized visitor selection can ask the customer launcher
to wake an idle ECS service. The launcher sets the desired count from zero
to one. Service Auto Scaling adjusts it after that, including back to zero.
Each Fargate task proves its identity, serves assignments through
`publisher/deployment` and watches its own service for replacement.

External ingress and relay processes enroll directly with private control using
keys restricted to one role, region, and ingress pool or relay service. Control
trusts key holders to supply process facts within that scope; no cloud identity
verifier is required. Enrollment issues an exact-registration, process-run
credential without creating a serving lease. Ingress receives its port inventory
before binding listeners and registering. Process credentials cannot enroll
another process. Removing a key invalidates its issued credentials; serving is
always bounded by current leases.

`control/api/private/process` owns this enrollment authority and credential
validation, consumed by the role APIs. It depends on their public wire contracts,
not their HTTP handlers. `transport/controlauth` owns the shared HTTP bootstrap
and in-memory credential, not process registration or lease loops. Control still
owns relay-service certificates, including wildcard coverage for child endpoints.
Opt-in ingress RTT endpoints use exact-hostname infrastructure certificates
issued by that same DNS-01 worker. Ingress terminates only those measurement
connections; service-hostname TLS still ends at the publisher. Control advertises
measurement origins explicitly rather than asking clients to derive hostnames.

## native and portable sdks

Node, Bun, and Python use native `tnl` processes. Browser and Cloudflare SDKs run
the same Go connector and service-run code through Go/WASM, without a local
listener. TypeScript supplies Fetch, WebSockets, streams, and storage.

Native relay connections use QUIC or WSS with yamux. Portable SDKs use WSS only
and have no direct UDP path. Browsers and Durable Objects can own publishers;
ordinary Workers own request-scoped connectors. `packages/ts/wasm` composes these
owners rather than implementing another tunnel engine.

Ingress measurement is an anonymous SDK operation in the caller's runtime.
`pkg/protocol/ingressv1` owns its WebSocket exchange, shared by ingress and the Go
SDK; TypeScript and Python bindings exercise that exchange against the same
ingress fixture. It needs no publisher or connector owner.

## process telemetry

`internal/observability` owns each native process's OTel providers, runtime
instrumentation, and OS process observations. Application, runtime, and process
metrics share those providers. OTLP and Prometheus `/metrics` are outputs of the
same instrumentation; neither a Prometheus collector nor a receiver-specific
metric conversion sits between them.

## find the code

```text
cmd/tnl, cmd/tnld       flags, process composition, output
internal/
  control/             server APIs and durable state
  ingress/             public visitor acceptance and forwarding
  relay/               publisher connections and visitor streams
  daemon/              server startup and shutdown
  publisher/           service publication and app registrations
    service/           service runs and target streams
    deployment/        publication of deployment assignments
    local/             project-scoped local tnl process
  connector/           visitor-side service connections
  installed/           installed jobs and OS supervision
  client/              shared auth, API clients, state, and projects
    background/       local jobs that outlive a terminal without a supervisor
  config/              project configuration types and validation
  transport/           connection and multiplexing mechanics
  policy/, security/   shared policy and security code
  clioutput/           client ASCII output renderer
contracts/             OpenAPI sources
pkg/api/               generated HTTP APIs
pkg/protocol/tunnelv1/  handwritten tunnel protocol
pkg/tnl/               public Go SDK
packages/{ts,py}/       TypeScript and Python SDKs
packages/ts/wasm/       Go/WASM SDK composition and host bindings
connect/               GitHub Action
tests/integration/     built-CLI tests and shared fixtures
tasks/, scripts/       checks, generation, and packaging
development/, deploy/  local stack and deployment templates
```

## how packages fit together

```text
commands and SDK adapters
           |
           v
       operations
           |
           v
processes, runs, and streams
           |
           v
shared clients, values, transport, and contracts
```

Commands handle arguments and presentation. Operations do reusable work. The
owner of a process, run, or stream starts its workers and waits for them to stop.
Cancellation requests cleanup; it does not prove cleanup finished.

Start with the package that already owns the work. Add a package for a separate
responsibility with a real caller, not because a file grew large. A child package
must not import its parent just to reach a helper.

Some boundaries worth knowing:

- `control/state` owns transactional permission checks and updates; it never
  imports HTTP handlers. Ingress and relay use control API clients, not state.
- `control/state` coalesces demand across the environments sharing an integration.
  After commit, `control/activation` calls the customer's AWS launcher using
  `transport/publisherwake`. Control can invoke the approved function. Only
  the customer launcher needs ECS access for startup. The customer's stack
  fixes the image, role, network and scaling bounds.
- `publisher/local` composes `app`, `localapi`, and `invocation`; the API does
  not call back into the process owner.
- `publisher/service` composes `httpaccess`, `requestlimit`, and `service/stream`
  for public and connector traffic. Those packages never import publisher root.
- `publisher/httpcache` owns run-local response storage and the shared process
  byte budget. Proxy and inline handlers use it after admission; it never
  decides visitor access or selects a target.
- `installed` uses publisher and connector operations. Shared client packages
  never import installed-process code.
- Project configuration types belong to `config`; evaluation and resolution
  belong to `client/project`. CLI commands supply arguments and prompts.
- `client/awsdiscovery` reads the implementer's AWS profile during authoring.
  Control checks provider evidence separately. Publishers resolve targets
  with their own role, without the implementer's profile.

The dependency tests in `internal/daemon/package_dependencies_test.go` enforce
these directions. Keep detailed behavior, package comments, and tests with their
implementation. Use [generation commands](contributing.md#edit-generated-sources)
when changing a contract or schema.
