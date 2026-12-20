# tnl transport architecture

*Design draft*

tnl carries application traffic over a multipath QUIC connection. The
**publisher** accepts that connection and connects to the application.
A client can reach the publisher through a local **connector** or a
public **ingress**.

```text
  Connector access

  psql ─── local TCP ─── Connector ═════ QUIC ═════ Publisher ─── PostgreSQL

  Public access

  Browser ─── TCP ────── Ingress ═══════ QUIC ═════ Publisher ─── Web app
     └─────────────────────── HTTPS ────────────────────┘
```

**An application connection can survive the loss of every path between
the two QUIC endpoints.** Both endpoints keep the connection state
while they find a way to exchange packets again.

Suppose Alice sends `COMMIT` to PostgreSQL just as her laptop loses
Wi-Fi. The database commits the transaction. The reply is still in
flight when Alice reconnects over cellular.

tnl can establish a new path to the same publisher. QUIC recovers the
missing bytes on the same stream. PostgreSQL sees one command on one
connection, and Alice gets the original reply.

If the database connection itself dies before the reply can be recovered,
the outcome is unknown. Opening another connection and sending `COMMIT`
again wouldn't recover the transaction. That distinction determines
where tnl keeps state, what it can retry and when it has to report failure.

## Architecture

There are three parts to a connection: control decides who can connect,
the endpoints decide how to reach each other, and QUIC carries the
application streams.

```text
                              Control
                         discovery, access
                          /             \
                     HTTPS               HTTPS
                        /                 \
          Connector or ingress           Publisher
                   |                         |
                   |══════ tnl session ══════|
                   |                         |
                   +------- direct UDP ------+
                   |                         |
                   +--- UDP --- R7 --- WSS --+
                   |                         |
                   +--- WSS --- R11 -- WSS --+
```

**Control** is the HTTPS API. It tracks publishers, their relay
registrations and which callers may reach each service. It signs
short-lived permissions that the endpoints and relays can verify
locally. Application traffic never goes through control.

**Connector and ingress** share the QUIC client role, called the
**initiator**. Both select a publisher, establish or reuse a **session**
with it, open streams, renew access and repair paths. A session uses
one end-to-end QUIC connection. A connector acts for one identity per
session. Ingress accepts public connections from **visitors**. Many
visitors can share an ingress session, each with a separate access
decision. Public access can require authentication.

**The publisher** is the QUIC server. It makes outbound connections to
relays and registers its service runs there, so it can run behind a
firewall. It authenticates its peer, approves paths and connects
admitted streams to the **target**, the application destination.

**Relays** forward encrypted QUIC datagrams. Each side connects to the
same relay using UDP or a secure WebSocket (WSS). The two sides can use
different transports. R7 and R11 are individual relays, not fixed slots.

**QUIC** owns streams, packet protection, path validation, congestion
control and recovery. tnl tells QUIC which paths it can use and which
one each sender prefers. A path change doesn't require a new permission
for every stream.

### A connection from start to finish

Alice's team publishes PostgreSQL as `db`. The publisher starts run 17
and registers it at R7. Alice's connector selects that run. Once R7
has a forwarding entry, it carries the QUIC datagrams between the
connector and publisher.

```text
  Connector          Control            R7            Publisher       Postgres
      |                 |                |                 |              |
      |                 |<-- CreateRun --------------------|              |
      |                 |--- run 17, permission ---------->|              |
      |                 |                |<-- register ----|              |
      |                 |<-- run 17 here-|                 |              |
      |                 |                |                 |              |
      |--- find db ---->|                |                 |              |
      |<-- candidates --|                |                 |              |
      | choose run 17   |                |                 |              |
      |-- new session ->|                |                 |              |
      |<-- P1 and R7 ---|                |                 |              |
      |                                  |                 |              |
      |--- register -------------------->|--- offer ------>|              |
      |<-- registered -------------------|<-- accept ------|              |
      |<========== QUIC handshake and confirmation =======>|              |
      |                                                    |              |
      |--- stream 4: OPEN -------------------------------->|              |
      |<-- accepted ---------------------------------------|              |
      |<================= SQL and replies ================>|<-- PID 812 ->|
```

P1 is the session permission. Alice can open a second database
connection on stream 8 without another control request or forwarding
entry. The publisher checks capacity again and connects to a different
PostgreSQL backend.

If Wi-Fi fails, tnl restores a path for the whole session. Both streams
can use it. If backend 812 fails, only stream 4 loses its database
connection. If Alice loses access to `db`, both streams stop.

### In this guide

| Section | What it covers |
| --- | --- |
| [Connections](#connections) | Ownership, the application API and typed state machines |
| [Establishing a connection](#establishing-a-connection) | Publication, discovery, registration and the handshake |
| [Moving packets](#moving-packets) | Encryption, forwarding, UDP records and WebSocket batches |
| [Multipath](#multipath) | Direct UDP, path selection and recovery after total path loss |
| [Access control](#access-control) | Admission, HTTP and native visitors, renewal and revocation |
| [Connection and publisher lifetimes](#connection-and-publisher-lifetimes) | [Failure semantics](#failure-semantics), completion, retries, handoff, restart and cleanup |
| [Infrastructure](#infrastructure) | Process identity, leases, relay hosts, certificates and DNS |
| [Performance and resource limits](#performance-and-resource-limits) | Scheduling, flow control and the work behind each request |
| [Observability](#observability) | Path headers, delivery evidence, recovery, audit and inspection |

## Connections

tnl divides responsibility across three layers:

* **`Service`** is the connector's service handle. It owns sessions
  for the publisher and service run selected by `Connect`.
* **`Session`** maintains one authorized QUIC connection from a connector
  or ingress to one service run. It manages paths and renews access.
* **`Connection`** owns one application operation on a stream of that
  session, including its target, deadlines and outcome.

The two QUIC endpoints are each other's **peers**. Alice's connector
sees the publisher as its peer. The publisher sees Alice's connector
as its peer. They share one tnl session.

A **service run** is one publisher serving one service for one lifetime.
Two publisher replicas can serve the same service at once. Each new run
gets the next **run number** for that service. Restarting either replica
creates a new run. Here two clients of `db` have selected different
runs. Each connector handle keeps its own selection.

```text
  Service: db
    |
    +-- Session with publisher A, run 17
    |     |
    |     +-- stream 0     Session control
    |     +-- stream 4     Connection to PostgreSQL, PID 812
    |     +-- stream 8     Connection to PostgreSQL, PID 936
    |
    +-- Session with publisher B, run 23
          |
          +-- stream 0     Session control
          +-- stream 4     Another connection to PostgreSQL
```

Only the initiator opens streams in a session. All are bidirectional.
Stream 0 is the **control stream**. It carries permission changes,
capacity updates and completion. Streams 4, 8, 12 and so on each carry
one application connection. A single HTTP connection can carry many
requests.

All streams in a session share its paths. A packet can carry data from
several streams, and a stream can outlive any path that carried it.

### The connector API

```go
// Successful path, with error handling omitted.
service, err := client.Connect(ctx, target)
conn, err := service.Open(ctx)

_, err = conn.Write(request)
err = conn.CloseWrite()
reply, err := io.ReadAll(conn)

err = conn.Close()
err = service.Close()
```

`Connect` selects a publisher once. It returns a **service handle** when
the session is confirmed and one authorized path works. At that point
the connector can expose a local listener. The publisher hasn't opened
a target socket or reserved a slot for a future client.

`Open` waits for the publisher to accept a new stream. A refusal fails
the call. The returned connection supports reading first, writing first
or half-closing immediately. `CloseWrite` leaves the reply direction
open. `Close` waits for [completion](#finishing-a-connection).

The SDK uses the admitted stream directly. A listener bridges each
accepted socket to `Open`; stdio does this once.

#### Setup and cancellation

The contexts passed to `Connect` and `Open` control setup. Each call
transfers ownership to its caller once, on success. For example:

```go
setup, cancel := context.WithTimeout(ctx, 5*time.Second)
conn, err := service.Open(setup)
cancel()
if err != nil {
    return err
}
// The caller now owns conn. The five-second setup limit has ended.
```

Publisher admission and transfer to the caller are separate decisions.
Suppose the publisher accepts stream 4 just as the caller cancels:

| Which event wins locally? | Result |
| --- | --- |
| Cancellation before stream creation | Return the cancellation error without opening a stream. |
| Cancellation before ownership transfers, even after acceptance | Return `nil, err`. The connector stops the operation, aborts remote work as needed and owns cleanup. A late acceptance can't expose the stream. |
| Ownership transfers first | Return `conn, nil`. Canceling the setup context can no longer interrupt the connection. |

Canceling one `Open` leaves sibling connections running. Likewise,
canceling the context after `Connect` succeeds leaves the service
handle usable.

#### Closing a service handle

`service.Close()` stops new opens, cancels pending ones and interrupts
active connections, including blocked reads and writes. It waits for
bounded completion and cleanup, then retires its sessions. An idle
client can't hold shutdown open. Other handles can keep using shared
relay connections and credentials.

Concurrent or repeated calls to `Close` on the same handle or connection
wait for the same shutdown and return its original result. To let work
finish naturally, stop opening connections, wait for the existing ones
to finish and then call `service.Close()`.

The same client works with an enrolled device, a workload session or a
registered key. Its credential provider identifies the subject,
authenticates requests and signs operations. The client checks that
the signer, parent login or workload session and service scope still
match the transport session. Several transport sessions can borrow the
same credential without owning its lifetime.

### Typed state machines

The interface to a session changes as setup progresses. For example, a
successful QUIC handshake establishes the publisher's identity. The
publisher still has to verify the initiator's permission on that
connection before it can accept an application stream.

```text
  Registered ──── handshake ───> Unconfirmed ──── confirm ────> Confirmed
      |                               |                            |
  Path bound                     Stream 0 only                 May open
```

The Go types expose the operations legal in each state:

```go
type ServiceID string
type ServiceRunID string
type PublisherID string
type SessionID string
type PublisherGeneration uint64
type PermissionGeneration uint64
type PathBindingRevision uint64
type TargetBindingRevision uint64
type PolicyRevision uint64

func (s *registeredSession) Handshake(
    ctx context.Context,
) (*unconfirmedSession, error)

func (s *unconfirmedSession) Confirm(
    ctx context.Context,
) (*confirmedSession, error)

func (s *confirmedSession) Open(ctx context.Context) (*Connection, error)
```

Calling `Open` on an `unconfirmedSession` fails to compile. So does
passing a `PublisherGeneration` where a `PermissionGeneration` belongs.
Go doesn't invalidate old references. A caller can still hold a
`confirmedSession` after its permission expires, so `Open` checks the
live session before admitting work.

Each machine has one owner. It validates incoming and stored values
before treating them as typed events or results. Before committing a
result it checks the owner, attempt, generation, revisions, permission
and deadlines again. A late success can't reopen a canceled operation
or release a slot twice. An explicit refusal and a missing answer have
different result types because only one can make a retry safe.

Connector and ingress share the session, path and connection machines.
The table shows the main transitions. Each linked section describes
the checks, early exits and cleanup.

| Lifecycle | Owner | Main transitions |
| --- | --- | --- |
| [Publisher ownership](#restarting-one-replica) | Control, per publisher identity | Unclaimed → Owned → Replaced → Released, or Owned → Released |
| [Service run](#publishing-a-service) | Publisher, per service run | Starting → Serving → Withdrawn → Closed |
| [Session](#confirming-the-session) | Session owner at each endpoint | Registered → Unconfirmed → Confirmed → Closing → Closed |
| [Path](#the-path-lifecycle) | Session at each endpoint | Candidate → Bound → Validating → Usable → Disabled → Retired |
| [Application connection](#opening-a-stream) | Operation owner at each endpoint | Opening → Negotiating → Admitted → Closing → Closed. Connectors skip Negotiating. |
| [Permission](#continuous-authorization) | Each recipient of the signed permission | Current → Replaced, Expired or Revoked |
| [Permission renewal](#continuous-authorization) | Holder requesting renewal | Idle → Requesting → Confirming → Idle |
| [Relay connection](#establishing-a-relay-path) | Endpoint and relay, each for its own end | Connecting → Connected → Closing → Closed |
| [Publisher registration](#how-a-publisher-becomes-discoverable) | Relay, per service run registration | Registering → Registered → Removed |
| [Forwarding entry](#inside-the-relay) | Relay, per session path | Preparing → Forwarding → Removed |
| [Certificate order](#issuing-once-installing-per-run) | Control, per scoped signing request | Pending → Issued or Failed |
| [Certificate installation](#issuing-once-installing-per-run) | Publisher, per service run and certificate | Staged → Confirming → Installed |
| [Infrastructure process](#three-deadlines-on-one-lease) | Ingress or relay process | Starting → Serving → Withdrawn → Closed |

Suppose Alice finishes sending a request and loses her last usable
path while waiting for the reply:

```text
                         Before                   After
  Session                Confirmed                Confirmed
  Permission P1          Current                  Current, same expiry
  Usable paths           1                        0
  New admissions         Allowed                  Blocked
  Stream 4               Admitted                 Admitted
  Stream 4, send         Finished                 Finished
  Stream 4, receive      Open                     Open
```

A machine owns its **state**. A **status** summarizes what an observer
sees. The CLI can display `Reconnecting` while the session stays
confirmed. Losing connectivity doesn't force a new handshake, and
restoring connectivity can't restore expired access.

### Generations and revisions

A **generation** orders successive owners or accepted permissions. A
**revision** identifies the underlying state a decision depends on.
Renewing access every minute advances the permission generation even
when the access rules haven't changed.

| Type | What it identifies |
| --- | --- |
| `PublisherGeneration` | The process that owns a publisher replica |
| `PermissionGeneration` | A step in one session's sequence of accepted permissions |
| `PathBindingRevision` | The exact sockets, approved sources and forwarding state for a path |
| `TargetBindingRevision` | The address and backend identity the publisher checked for admission |
| `PolicyRevision` | The service rules being enforced |
| `CredentialRevision`, `AuthorityRevision` | The signing credential and the access facts control checked |
| `LeaseRevision` | The infrastructure run and registration being renewed |
| `RightsRevision` | The workload rights installed by the client |

Revisions are scoped to their owner. An authority revision, for example,
is an opaque value compared for equality. A new path binding doesn't
imply a new permission, and a new permission doesn't approve a new IP
address.

## Establishing a connection

There are two independent choices on the way to `db`: which publisher
should serve the connection, and how to reach it. The nearest relay
may be connected to a publisher on the other side of the world.

### Publishing a service

The publisher needs a service identity, an approved target and at least
one way for new clients to reach it. For `tnl publish 3000`, the target
is the app listening on port 3000 at the publisher.

```text
  Select or allocate a service              Claim the publisher replica
              |                                          |
              +--------------------+---------------------+
                                   |
                             signed CreateRun
                                   |
                +------------------+------------------+
                |                  |                  |
        Install certificate   Check target     Register at a relay
                |                  |                  |
                +------------------+------------------+
                                   |
                    Check policy, ownership, endpoint
                       and applicable deadlines
                                   |
                                Serving
```

The publisher signs `CreateRun` with its identity, expected generation,
service, configuration revisions, operation ID and the hash of a fresh
run token. Control checks the publisher's authority and the requested
configuration before creating the run in `Starting`.

Only a `startingRun` can finish startup. Failure or cancellation takes
it directly to `Closed` after cleanup. Once the initial publication
checks pass, only a `servingRun` can admit work. A `withdrawnRun` can
finish [eligible existing work](#handoff-between-publishers) until its
cutoff. It becomes a `closedRun` when that work and cleanup end.

The reply contains the run ID and number, hostnames, certificate plan,
service policy, run permission, limits, setup deadline and a directory of
relays the publisher can use. The CLI, SDK or deployment integration
receives the public run details before the publisher announces readiness.

Three secrets serve different purposes:

| Secret | What it authorizes |
| --- | --- |
| Publisher signing key | Signed operations for this enrolled identity, within its grants or assignments |
| Run token | Certificate operations, readiness, renewal, withdrawal and close for one run |
| Service TLS private key | Proof of the service identity during TLS |

The publisher generates all three. Control stores the run token's hash.
Neither the token nor the service key can claim the replica or create
another run. Relays receive neither secret.

If the `CreateRun` reply disappears, the publisher retries the same
signed operation with the same token hash. Control returns the original
run and deadline. The publisher can also cancel by operation ID without
knowing the run ID. If creation won the race, cancellation closes that
run. If cancellation won, the late creation fails. Temporary service
allocation has the same retry rule and its own operation ID.

### Who chooses the target

An interactive publisher selects an existing service or requests a
temporary one. Control checks that the caller has the corresponding
right. A named service grant alone doesn't authorize a new allocation.

A managed publisher receives an **assignment** specifying the services,
environments and targets it may serve. The CLI, SDK, installed worker
and infrastructure integrations use the same assignment checks.

```text
  Managed publisher                                      Control
        |--- inspect assignments --------------------------->|
        |<-- generation, bindings, required credentials -----|
        |    verify local keys and exclusive ownership       |
        |--- claim expected generation --------------------->|
        |<-- accepted generation ----------------------------|
        |--- CreateRun for each selected service ----------->|
```

Inspection doesn't change ownership. A replacement missing a required
local key fails before displacing a working publisher.

Control checks the actual deployment, process, environment and project
limits. Assignment identity survives a rename. Deleting and recreating
an assignment under the same name doesn't restore its old rights.
Removing staging leaves production running.

Active runs learn about assignment revisions during renewal. A worker
fetches changed configuration and reports the revision it applied. With
no active runs, one read-only check covers all its environments.

At the publisher, both ingress and connector use the same target
binding: an address, a backend identity and a revision.

* A fixed target comes from the service configuration.
* A registered app supplies a live registration and owner. Named
  publication renews directly with that owner and rediscovers it on
  failure or replacement.
* A container target includes the immutable container identity and its
  published address. Discovery checks the local daemon, project,
  placement, worktree and mounts within the authorized scope.

A new container can listen at exactly the old address. Its predecessor's
readiness result doesn't apply. New connections wait for a current
binding; existing sockets stay attached to the original backend.

### How a publisher becomes discoverable

The publisher connects to a relay and presents its signed run permission.
While a **publisher registration** is `Registering`, the relay checks
the publisher, source, certificate, lease, limits and any withdrawal or
guest restrictions. Once it's `Registered`, initiators can request
forwarding to that service run. Rejection or loss of the publisher's
relay connection takes the registration to `Removed`. The relay reports
changes to control in numbered batches.

```text
  Publisher                      Relay R7                      Control
      |--- register run 17 -------->|                              |
      |<-- registration 7 ready ----|                              |
      |                             |--- batch 42: add 7, 8, 9 --->|
      |                             |<-- applied 42 ---------------|
```

One ready publisher registration is enough for initial publication
once the target, certificate, ownership and public endpoint requirements
are satisfied. Public DNS and ingress can take longer to become ready
than connector access.

R7 can accept traffic for registration 7 as soon as it's ready locally.
Until R7 reports it, a new initiator asking control about run 17 won't
see it. A publisher can also tell an established session about the new
registration before control learns about it.

Control maintains three views with different update patterns:

| View | Example | How it changes |
| --- | --- | --- |
| Service discovery | `db` has runs 17 and 23. | A connector asks about one service. Ingress receives its routes and fetches changed routing groups. |
| Relay directory | R7 accepts UDP and WSS at these addresses. | Control returns scoped directory revisions during creation, permission and lease exchanges. |
| Publisher registrations | Run 17 is registered at R7 and R11. | Relays report changes to their local registrations. Control returns the reported registrations with the first session permission. |

If R7 loses the reply to batch 42, it can retry against a different
control replica. The batch is applied once. At lease renewal the relay
and control compare progress. A gap triggers a bounded reconciliation
of that relay's entries. A delayed removal of registration 7 can't
remove registration 8.

An expired relay lease hides its listings even if nothing writes to
the database. A late renewal alone can't establish that the old
connections survived.

### Target readiness

The publisher owns one readiness decision per service run. It reports
`TargetReady` at startup and immediately when the value changes. Both
connector and ingress use that decision.

Suppose PostgreSQL refuses a connection. The dial fails that operation
and triggers a readiness check. A thousand concurrent dial failures
share one check. Individual failures don't change `TargetReady` on
their own. Caller cancellation and a full publisher say nothing about
the target. If the backend identity is invalid, the publisher blocks
new admissions immediately until it verifies the binding again.

When the check fails, the run stays `Serving` but stops admitting work,
even on existing sessions. Pending negotiations are canceled. Callers
don't queue up waiting for the target to recover:

| New work | Result while `TargetReady` is false |
| --- | --- |
| Connector `Open` | Return a typed target-unavailable error. |
| Ingress connection | Choose another eligible run if the [retry rules](#when-a-retry-is-safe) allow it. |
| HTTP request reaching the publisher | Return `503 Service Unavailable` where possible. |

An active transaction, response or WebSocket can continue on its
original backend while authorized. Sessions and relay connections stay
open. A successful check can restore admission once all other conditions
pass. It can never reverse withdrawal.

### Selecting a publisher

The initiator selects locally. Control checks the exact choice before
granting permission for a new session.

```text
  Connector: service and identity          Ingress: public destination
                 |                                      |
                 +------------------+-------------------+
                                    |
                           Find eligible runs
                                    |
                   Filter by policy, readiness and pin
                                    |
                            Select one run
                                    |
                     Compatible confirmed session?
                           /                 \
                         yes                  no
                          |                    |
                  Check local access     Request permission
                   and capacity          and registrations
                          |                    |
                          |             Establish session
                          |                    |
                          +---------+----------+
                                    |
                              Open a stream
```

Ingress looks up HTTPS by hostname and port, and native services such
as PostgreSQL by the assigned destination port in its pool. It learns
which routing groups changed when it renews its lease. Updates include
removals, and replies from an old lease cannot overwrite the current
view.

The selector respects the service, environment, protocol, endpoint,
target trust and any publisher pin. With no history it chooses randomly
among eligible runs. It favors useful existing sessions while giving
untried publishers a share of new demand.

Publishers send capacity hints on stream 0. The selector combines these
with local pending work, available stream credit and recent delivery
performance. A stale hint means capacity is unknown. Another client
can always take the last slot before `OPEN` arrives.

A connector's `Connect` fixes the choice for subsequent `Open` calls.
Ingress can select for each new visitor. It can skip a full run and
consider each eligible alternative once, subject to the
[retry rules](#when-a-retry-is-safe). Repairing a path never selects a
different publisher.

### Starting an idle service

A service scaled down to zero can start on demand. Both initiators
interpret the same typed discovery results:

| Result | Action |
| --- | --- |
| `Available` | Select an eligible run. |
| `Idle` | Request startup if the caller and service allow it. |
| `Starting` | Wait for a matching ready run within the original deadline. |
| `Denied` | Stop. |

Only `Idle` permits a launch. A lookup failure, missing pin or full
publisher doesn't imply an idle service.

A connector with access or a request to the main public HTTP hostname
can wake the deployment. For HTTP, control checks the ingress lease,
service, hostname, endpoint revision, assignment and visitor IP.
Run-specific aliases and public native connections can't start compute.

Control records one dispatch per integration in a 30-second window,
across services and replicas. It sends the installation ID, activation
ID and expiry to infrastructure, which decides what to start. A lost
launcher reply doesn't justify another immediate launch.

The startup wait is separate from the service run. A launcher
acknowledgment leaves the wait in `Starting` until discovery returns
`Available` or `Denied`. Concurrent callers can share the wait. Each
retains its own access checks, cancellation and deadline. Startup is
limited to 90 seconds from the caller's first attempt, subject to
earlier limits.
The ordinary connection setup timeout applies once the service is ready.

`tnl status` observes the service. An unpinned `tnl verify` makes a real
connection and can wake it. With `--publisher`, verification checks
only the named publisher.

### The first path

Suppose UDP is blocked at both ends. The publisher is already connected
to R7 over WSS. Alice's connector can reach R7 the same way.

```text
  Connector             Control              R7                  Publisher
      |--- create(17) ---->|                  |                      |
      |<-- P1 + R7 info ---|                  |                      |
      |                                       |                      |
      |--- WSS, REGISTER -------------------->|                      |
      |                                       |--- OFFER + source -->|
      |                                       |<-- ACCEPT -----------|
      |<-- REGISTERED + observed source ------|                      |
      |                                       |                      |
      |--- QUIC Initial in a binary batch --->|--- same datagram --->|
      |<============ end-to-end QUIC handshake via R7 ==============>|
      |--- stream 0: confirm session, P1 and handshake ------------->|
      |<-- stream 0: accepted, capabilities -------------------------|
```

P1 is control's first signed permission for this session. It identifies
the role, subject, key, owner and parent credential; the session ID,
service, publisher, run and endpoint; the relevant policy, trust and
authority revisions; and the time limits. The reported publisher
registrations arrive alongside P1. They can change independently.

Ingress uses the same exchange. Its session permission lets that
ingress process introduce visitors and report their observed addresses
for the chosen run, subject to its lease. If 96 visitors arrive
together, they can share one session. Each still needs independent
admission.

### Establishing a relay path

A **relay connection** is one authenticated UDP or WSS connection
between an endpoint and a relay. Compatible sessions can share it
when the relay run, identity, role, source restrictions, trust and
grants agree.

UDP and WSS use the same lifecycle. While `Connecting`, each side
authenticates the connection and checks capabilities. Only `Connected`
allows management operations and authorized forwarding. Setup failure,
cancellation or loss of the connection leads to `Closing`. Each side
stops new work and invalidates the registrations and forwarding entries
that depend on that connection. After cleanup it's `Closed`. A reconnect
creates a new relay connection with fresh keys.

The publisher registration tells the initiator where to find run 17.
To carry this session's packets, the relay needs a **forwarding entry**
that pairs the initiator's relay connection with the publisher's.
The exact sockets, forwarding state and approved sources form the
**path binding**. Reconnecting to the same hostname needs a new binding.

1. `REGISTER` names the destination publisher registration. The relay
   checks the incoming relay connection, its lease, the signed forwarding
   permission and capacity for both directions.
2. `OFFER` carries the request and the source the relay actually saw.
   The publisher verifies the initiator's proof, relay, run, session ID,
   attempt, path binding revision and current service policy.
3. `ACCEPT` comes over the publisher's relay connection. The relay
   rechecks both ends and installs both directions together.
4. `REGISTERED` identifies the committed forwarding entry. A lost reply
   can be reconciled with the relay using the same operation. A
   replacement names its predecessor, so a delayed result cannot
   displace a newer entry.

The exchange requires **zero control requests**. The relay and publisher
apply existing permission to the sockets they see now, even if the
sockets didn't exist when control signed it.

For a connector, the publisher checks the IP observed by the relay
against service IP rules. The authenticated relay reports what it saw
on that connection and continues to enforce that source. For ingress,
the relay sees the ingress process. The visitor's own address arrives
later inside `OPEN`.

### Confirming the session

The session starts in `Registered` once the first forwarding entry
and path binding are in place. This lets it start the QUIC handshake
on path 0. Other successful attempts can become alternative paths on
that connection.

The forwarding entry allows a bounded handshake. An `Initial` doesn't
prove the sender's identity, so each endpoint isolates provisional state
by relay connection, path binding and attempt, enforces address
validation and limits setup time, bytes and memory.

The initiator verifies the publisher's service certificate and hostname.
Both ends check the TLS key exchange, tnl application protocol and
negotiated multipath support. The session is now `Unconfirmed`. The
only tnl exchange allowed is confirmation on stream 0. The endpoints
compare roles, `SessionID`, service, publisher, run and initial path
binding. The initiator proves possession of the key named in its
permission on this handshake. The publisher explicitly accepts and
returns its capabilities.

The registration proof has to apply to the actual relay connection,
including on first use. The handshake proof binds the identity to the
end-to-end QUIC connection. Browser-owned WebSockets don't expose TLS
exporters, so the shared registration exchange can't depend on one.

Only a `Confirmed` session can accept requests for application streams,
exchange diagnostics or share private address candidates. The session
doesn't use QUIC 0-RTT. [Losing every path](#losing-every-path) blocks
new admissions but leaves a live QUIC session confirmed.

Failed or canceled setup goes directly from `Registered` or `Unconfirmed`
to `Closing`. Shutdown, loss of the QUIC connection, session denial or
expiry also lead to `Closing`. New admissions stop. Known denial stops
affected traffic immediately. The session reaches `Closed` only after
joining [completion work](#finishing-a-connection), stopping renewals,
releasing its paths and finishing its own cleanup. Other sessions can
keep using a shared relay connection.

## Moving packets

One end-to-end QUIC connection carries the application streams. On a
direct path, tnl sends its encrypted datagrams over UDP as they are.
On a relay path, each relay connection adds its own protection.

For a UDP relay connection, two kinds of traffic share a socket:

* **Management.** A separate QUIC connection to the relay carries
  reliable messages such as `REGISTER` and `ACCEPT`.
* **Forwarding.** Each UDP record carries one complete end-to-end QUIC
  datagram. The sender writes the record directly to the UDP socket,
  outside the management QUIC connection.

If a forwarded record is lost, the relay doesn't retransmit it. The
end-to-end QUIC connection recovers the missing stream bytes, possibly
on a different path. Only that connection handles congestion control
and loss recovery for the application data.

```text
  Direct UDP
  +------------------------------------------------------------+
  | Encrypted QUIC datagram D                                  |
  +------------------------------------------------------------+

  Relayed UDP
  +--------------------+---------+-----+-----------------+-----+
  | Version / selector | Counter | Ref | Datagram D      | Tag |
  +--------------------+---------+-----+-----------------+-----+
           4 B             8 B     4 B      unchanged      16 B
  |<---- authenticated header -->|<--- encrypted body -->|

  Relayed WSS, inside WebSocket TLS
  +-------+-------+-----+--------+-----------------+-----+
  | BATCH | Count | Ref | Length | Datagram D      | ... |
  +-------+-------+-----+--------+-----------------+-----+
                  |<------- one batch item ------->|
```

`D` is the unit of forwarding. QUIC may pack data from several streams
into one packet or several packets into one datagram. `Ref` selects a
forwarding entry on one relay connection. The relay changes the
reference and preserves the entire datagram, even when the two sides
use different transports.

```text
  Connector C7                 Relay R7                   Publisher P19
      |                            |                            |
      |--- UDP [42, D] ----------->|                            |
      |                            | C7:42 → P19:12             |
      |                            |--- WSS batch [12, D] ----->|
      |                            |                            |
      |                            |<-- WSS batch [12, E] ------|
      |                            | P19:12 → C7:42             |
      |<-- UDP [42, E] ------------|                            |
```

R7 authenticates and opens the connector's UDP record. It looks up
reference 42 on C7 and sends the same `D` with reference 12 over P19's
WebSocket. If P19 used UDP, R7 would seal a fresh record with the
key for R7 → P19. In both cases the application bytes inside `D` stay
encrypted until they reach the publisher.

### What each key protects

For public HTTPS through a WSS relay, three layers of protection overlap:

```text
  Browser                  Ingress                 Relay             Publisher
     |                        |                      |                   |
     |                        |<----- WSS / TLS ---->|<--- WSS / TLS --->|
     |                        |<======== end-to-end QUIC TLS ===========>|
     |<========================= browser HTTPS =========================>|
```

* **Relay connections** protect traffic between each endpoint and the
  relay. A UDP relay connection derives directional keys from its
  management QUIC connection's TLS exporter. WSS uses the WebSocket's
  TLS connection.
* **The tnl session** uses QUIC to protect streams end to end. The relay
  sees addresses, routing metadata, timing and sizes, but has no access
  to the session's traffic keys.
* **Visitor HTTPS** terminates at the publisher. Ingress reads the
  hostname from the ClientHello and forwards the original bytes. It
  doesn't hold the service key or see HTTP headers and bodies.

Control HTTPS, each relay connection and end-to-end QUIC independently
require verified TLS 1.3 with `X25519MLKEM768`, including on resumption,
reconnect and fallback. tnl uses **ML-DSA-65** wherever it signs,
including operations, permissions and delivery results. The TLS key
exchange and the signature on an externally issued certificate are
separate checks.

For raw TCP through a connector, QUIC authenticates the publisher and
protects the stream. Applications can still negotiate their own TLS.
The publisher's connection to a TLS target has its own trust settings.

### Inside the relay

A forwarding entry reference is local to one relay connection. It
selects an entry the relay has already installed. It grants no access
by itself.

```text
  Incoming                    Outgoing                  Entry
  Connector C7  + 42   ────>  Publisher P19 + 12         X
  Publisher P19 + 12   ────>  Connector C7  + 42         X
  Connector C8  + 42   ────>  Publisher P19 + 31         Y
```

C7 and C8 can both send reference 42 without sharing a destination.
The entry binds the two relay connections, roles, session ID, service
run, revisions, source policy, permissions, deadlines and reserved
resources.

```text
  Preparing ───── publisher accepts, relay rechecks ────> Forwarding
      |                                                       |
      +────────── denial, expiry, loss or replacement ────────+
                                  |
                               Removed
```

`Preparing` reserves space while the relay waits for the publisher.
Only `Forwarding` allows packets through, with both directions installed
together. The relay checks the current entry and path binding on both
sides locally. The normal forwarding path needs no control call,
database read or additional per-entry HMAC.

`Removed` stops forwarding before the relay wakes blocked writers.
Once in-flight work ends, cleanup releases the resources. A replacement
gets fresh references on both sides. A late completion can only release
the entry it started on.

Removing one entry leaves other sessions alone. Losing a publisher's
relay connection removes every registration and entry that used it.
The sessions can survive on other paths.
[Drain restrictions](#draining-a-shared-relay) apply independently of
these lifecycles.

The relay accounts for relay connections, publisher registrations,
forwarding entries, memory, processing and bandwidth. It can refuse a
new entry when full. It can't distinguish visitor 97 from visitor 96
inside an established session. Visitor capacity belongs to the endpoints.

### Relay management

On UDP, management messages travel on a reliable stream of the
management QUIC connection. On WSS, the same operations use binary
messages. Both work independently of the session's control stream.
The endpoints can establish a relay path before the end-to-end QUIC
handshake or after the last path fails.

| Operation | Purpose |
| --- | --- |
| `CLAIM`, `RENEW`, `WITHDRAW` | Register a service run, present current permission or withdraw a publisher registration. |
| `REGISTER`, `OFFER`, `ACCEPT`, `REGISTERED`, `DELETE` | Install, replace or remove forwarding for a session. |
| `DRAIN`, `RESULT`, `CANCEL` | Announce a cutoff, report an outcome or stop pending work. |
| `BATCH`, `BARRIER`, `RECEIVED` | Forward WSS datagrams and bound outstanding writes. |

A request ID matches a reply to a sender. The authenticated operation ID
and its inputs determine whether a retry is the same operation. Canceling
a request can't erase a result that already committed.

Each relay connection has one reader and one scheduled writer. The reader
checks version, direction, state and message size before dispatching
work. A slow handler can't block the reader. Individual fields can have
tighter limits than the transport, including the 8 KiB limit for
connector leg proofs and service headers.

### UDP and the 1,200-byte minimum

The proposed record adds **32 bytes** to `D`. A 1,200-byte QUIC
datagram becomes a 1,232-byte UDP payload. That fits a basic IPv6 path
with a 1,280-byte MTU.

```text
  IPv6 MTU of 1,280 bytes              UDP payload capped at 1,200 bytes

   1,280  IP packet                      1,200  UDP payload
     -40  IPv6 header                      -32  relay record overhead
      -8  UDP header                     -----
     -32  relay record overhead          1,168  too small for QUIC
   -----
   1,200  available to QUIC                     use WSS on this leg
```

The selector identifies at most one UDP relay connection on the
receiving socket. Setup resolves collisions before using the selector.
The receiver checks source, length, direction and replay bounds, then
authenticates the record before trusting its contents or advancing the
replay window.

The counter belongs to a directional key. A failed write still consumes
the counter. Replacing a forwarding entry neither resets the replay
window nor makes an old reference reusable. Keys and relay connections
rotate before their usage or identifier limits.

The path's maximum datagram size is the smallest usable limit across
both endpoints and both legs, calculated separately for each direction.
The relay removes one wrapper before applying the other, so a UDP/UDP
path doesn't subtract 64 bytes from one packet.

Before the first `Initial`, each leg must demonstrate that it can carry
the minimum. A successful management handshake alone isn't enough.
Authenticated, padded checks cover cases where ordinary traffic hasn't
established the size.

QUIC can probe larger sizes. A size increase depends on whole-datagram
submission and authenticated receipt on that path. An ACK returning
on a different path says nothing about that return path's MTU.

If large packets disappear, the endpoints reduce the limit, report
failures on the far leg and revalidate. A leg below the minimum can
switch to WSS while the other stays on UDP. A direct path below the
minimum gives way to a relay.

tnl never fragments a QUIC datagram. Native sockets can batch I/O and
use `UDP_SEGMENT` and `UDP_GRO` where available. Each offloaded segment
is a complete, independently protected record. Source selection and ECN
validation remain specific to the path.

### WebSocket batching

One uncompressed binary WebSocket message carries one management
operation or a batch of complete datagrams. The proposed batch limit
is 16 items or 64 KiB including framing, whichever comes first.
If only one datagram is ready, the writer sends it immediately.

The receiver checks the count, lengths, item limits and end of the
message before releasing any datagrams. Within a valid batch, a stale
reference drops only its own item.

| Incoming | Outgoing | What the relay does |
| --- | --- | --- |
| UDP | UDP | Open the record, look up the destination and seal a new record. |
| UDP | WSS | Open records and group ready datagrams by destination WebSocket. |
| WSS | UDP | Parse the batch and protect each outgoing datagram separately. |
| WSS | WSS | Check each item and regroup it using the destination references. |

WSS carries no UDP wrapper or second stream protocol. QUIC provides
stream multiplexing, flow control and resets. A WebSocket opened by a
web app is separate from this transport: its bytes can travel over a
direct UDP path just like any other application traffic.

### When a packet has already been queued

Suppose a writer submits 16 datagrams. The kernel accepts 10 and returns
an error. While the writer waits to retry, the publisher disables one
of the paths represented in the batch.

The first 10 datagrams count as submitted. The writer checks the
remaining six against their original path bindings and permissions.
It drops any that are no longer allowed. QUIC can send the missing
stream ranges in new packets on a usable path.

```text
  Send      select ── reserve ── protect ── queue ── recheck ── submit
               |                                        |
               └─── same path binding and permission ───┘

  Receive   identify ── stage ── authenticate ── commit ── deliver
               |                                   |          |
               └────── same receive origin ────────┘     access check
```

The sender chooses the path before assigning the packet number, size,
pacing and congestion credit. Protected bytes never move to another
path. A late write result, ACK or loss notification can't release the
same buffer twice.

The receiver orders the final permission check and packet commit against
path invalidation. A packet can authenticate under valid QUIC keys and
still belong to a disabled path. If invalidation wins, that packet
can't change the key phase, ACK or duplicate state, migration, idle
timer, stream bytes or delivery measurements. Cryptographic usage
accounting still applies.

Reliable bytes must be stored before acknowledgment. Application
access is checked again before the bytes reach a caller or target.
Neither side holds an authorization lock across blocking network I/O.

### When the runtime owns the WebSocket

Native writers can rebuild an unsent batch. If cancellation interrupts
a partially written message and the writer can't safely continue, it
closes the relay connection, records the uncertain prefix and repairs
the affected paths.

Browser and Worker runtimes own a message as soon as `send()` accepts
it. tnl checks each item immediately before that call. Acceptance tells
us neither when the message went on the wire nor whether it arrived.

Where the runtime exposes `bufferedAmount`, the writer limits the
backlog plus the next message. Otherwise, an ordered receipt bounds
outstanding work:

```text
  Writer                         Receiver
     |--- batches and control ------>|
     |--- BARRIER(21) -------------->|
     |<-- RECEIVED(21) --------------| parsed through 21
     |    release that prefix        |
```

The limit is 256 KiB and 257 messages, including control traffic and
space for the barrier. Only one barrier is outstanding. Its receipt
must match this connection and ID. It confirms parsing through that
point, not forwarding or application delivery.

The reader keeps processing receipts while the writer waits. Otherwise
two full queues could leave each endpoint waiting on the other. The
wait ends on cancellation, expiry, close or ten seconds, whichever
comes first. Once TCP stalls, new messages can't overtake bytes the
runtime already accepted.

## Multipath

Each session has one QUIC connection and a set of paths. The streams,
TLS state and application state belong to the connection. Each path
has its own application packet numbers, connection IDs, congestion
window, pacing, RTT, loss recovery and MTU.

```text
  Connector                                              Publisher
      |                                                      |
      |------------------- Direct UDP ---------------------->|
      |                                                      |
      |<------- UDP -------- Relay R7 --------- WSS ---------|
      |                                                      |
      |........ WSS ........ Relay R11 ........ WSS .........|
                         alternative path
```

In this example the connector sends directly and the publisher replies
through R7. Either can switch to R11 without asking the other to switch.
Each sender has its own **preferred path**. It can switch to any usable
**alternative path**. The sender doesn't aggregate bandwidth across paths.

### The path lifecycle

Either endpoint can suggest a candidate path. Only the initiator opens
an additional path. Both endpoints approve the path and establish its
binding before QUIC tests whether it works.

```text
  Candidate ──────> Bound ─────> Validating ───> Usable
      |               |              |              |
      +---------------+--------------+--------------+
                              |
                           Disabled ───> Retired
```

| State | What it permits |
| --- | --- |
| Candidate | The endpoints check whether current permission allows the proposed path. |
| Bound | Both endpoints have approved the exact sockets, sources and any forwarding state for the path. |
| Validating | QUIC can exchange validation traffic on the bound path. |
| Usable | Either sender can select the path for application packets. |
| Disabled | Neither direction may use this path binding locally. Outstanding work can finish cleanup. |
| Retired | Outstanding writes, accounting and connection ID retirement are complete. The endpoint has released the path's resources. |

The handshake establishes reachability on path 0. Additional paths use
QUIC path validation. The Go types keep binding, validation and choice
separate:

```go
func (p *candidatePath) Bind(ctx context.Context) (*boundPath, error)
func (p *boundPath) Validate(ctx context.Context) (*usablePath, error)
func (p *usablePath) Switch() error
```

`Validate` owns the wait in `Validating`. Success doesn't switch
application traffic. Only a still-usable path can become preferred.
Temporary loss doesn't disable a path. Failed setup, cancellation,
denial, expired consent or an invalid binding can disable even the last
path. `Disabled` is irreversible. A replacement needs a fresh binding
and path ID, even at the same address.

At each endpoint the mapping looks like this:

```text
  Session ID + QUIC path ID
      └── path binding revision, attempt and direction
            ├── relay forwarding entry or nominated ICE pair
            ├── expected receive origin and physical writer
            └── source approval, permission and size limit
```

Path 0 uses the first approved binding. On an additional path the
endpoints need to agree on a fresh ID and have enough connection IDs
(CIDs) before a probe can commit. A CID or familiar source address
alone doesn't authorize the path.

The proposed design binds the path ID during forwarding setup or the
ICE exchange. The publisher installs the expected receive origin before
accepting setup. The initiator checks the matching result before probing.
A failed or uncertain assignment consumes its path ID.

Spare CID credit matters most when all paths fail. For example, a
session using three paths could keep credit for two more. It can then
lose all three, fail one validation and still try another. Unused
credit opens no sockets and grants no forwarding rights.

### Finding alternatives

Publishers choose relays from the directory. Initiators choose among
relays where the selected run is actually registered. If only R7 has
the run, the initiator tries R7 immediately. Relays don't route through
one another to find a publisher.

The endpoints reuse compatible relay connections and recent results. When
opening a session they can try up to two distinct relays together:
a recent success and an untried candidate, or two random candidates
with no history. The first qualifying result is enough. UDP and WSS
can also race for a single relay connection. The unused attempt is
canceled and cleaned up.

Infrastructure can label replicas with a **discovery group** so a large
deployment doesn't dominate exploration. The selector shuffles the
groups, then tries an untried member of each before starting another
round.

```text
  Eligible relays                  One possible order
  A: A1 A2 A3 A4                   Round 1    B1   A3   C2
  B: B1                            Round 2    C1   A1
  C: C1 C2                         Round 3    A4
                                   Round 4    A2
```

Adding twelve more members to A leaves its chance of going first at
one in three. A group says nothing about geography, authority or
physical independence.

By default a publisher keeps one relay connected while idle and aims
for two or more under demand. A quiet transaction counts as demand.
The publisher releases surplus connections when they're no longer
needed. Restoring connectivity takes priority over exploring new paths.

The publisher can register at another relay and announce it on stream 0.
The initiator resolves the relay against its own trusted directory.
A hint can't direct it to an arbitrary address.

### Adding direct UDP

Direct UDP is an optimization on an established session. The endpoints
keep using the relay while ICE discovers and tests a direct path.
For public traffic, the ICE endpoints are ingress and publisher. The
visitor doesn't participate.

```text
  Initiator                     STUN service                   Publisher
      |<============ confirmed session over a relay ==============>|
      |--- stream 0: ICE offer, fresh credentials ---------------->|
      |<-- stream 0: ICE answer -----------------------------------|
      |--- gather mappings ------->|<------- gather mappings ------|
      |<=========== exchange candidates as discovered ============>|
      |<----------- authenticated direct STUN checks ------------->|
      |--- nominate pair ----------------------------------------->|
      |<-- nomination succeeds ------------------------------------|
      |    each end checks the nominated socket and source         |
      |<----------- QUIC PATH_CHALLENGE / PATH_RESPONSE ---------->|
      |    either sender can now select the direct path            |
```

**ICE finds a working pair.** Both endpoints check that they're allowed
to disclose addresses before exchanging candidates or sending checks.
They use the same UDP socket for discovery, checks and traffic. A
UDP-capable relay can provide STUN; a WSS-only relay can't.

With Trickle ICE, candidates travel on stream 0 as they're discovered.
Checks preserve distinct interfaces and interleave IPv4 and IPv6,
preferring comparable IPv6 candidates without delaying working IPv4.
The endpoints pace checks across sessions and discard redundant pairs.
Authenticated responses can reveal mappings absent from the original
candidate list.

**The endpoints approve the source.** A laptop might see
`192.168.1.20:5000` locally and `203.0.113.8:43120` through STUN.
Neither establishes the address the publisher actually receives from.
The publisher checks the authenticated source on the nominated pair.
If that source can't be approved, the session stays on a relay.

**QUIC validates the path.** The endpoints bind the exact pair to the
path before the first probe. Selection requires current consent and a
working 1,200-byte datagram. No additional TLS handshake or application
opening is needed.

ICE work runs outside the stream 0 reader. Candidates have bounded
queues behind urgent control messages. An overloaded attempt can stop
without interfering with renewal, completion or existing consent.
A higher-numbered offer with fresh credentials restarts ICE. The old
attempt ends before the new one takes over.

Established packets go to QUIC by destination CID. STUN transactions
have separate dispatch. The receiver still checks the socket and
source against the path binding before accepting a packet, including
after CID rotation.

### Direct consent

An ICE nomination doesn't give either endpoint indefinite permission
to send to that address. Under
[RFC 7675](https://www.rfc-editor.org/rfc/rfc7675.html#section-5),
each endpoint sends authenticated STUN Binding requests at randomized
intervals of four to six seconds.

Only a matching authenticated success on that pair refreshes consent.
The clock starts at receipt. An earlier outstanding request can still
succeed before expiry. Incoming requests and QUIC ACKs don't renew it.

```text
  Last success        unanswered checks                       Expiry
       0 s ──── 4 s ──── 9 s ──── 14 s ──── 20 s ──── 25 s ──── 30 s
        |                                                        |
        └───────── same pair may still be usable ────────────────┘
```

After 30 seconds without success the endpoint disables the direct path
and discards outstanding transactions. An authenticated STUN 403 ends
consent immediately. A late reply can't revive it.

Wi-Fi can disappear for four seconds and return with the same socket
pair. If consent and access are still current, direct traffic can
resume. If the IP changed, even a one-second interruption needs new
source approval. QUIC can switch to a relay in either case without
waiting for the consent timer.

### Choosing a path

**Relay selection** chooses which relay to connect to. **Path selection**
chooses which established path to send packets over. The same path
scheduler runs on connector, ingress and publisher. It makes one
decision per session and outgoing direction. A publisher might share
its relay connections across three sessions while preferring a
different path for each.

| Session | Toward publisher | From publisher |
| --- | --- | --- |
| Alice's connector | Direct | R7 |
| HTTP ingress | R11 | R11 |
| Native ingress | R7 | Direct |

The scheduler filters by permission first, then usable delivery, then
quality. Both `auto` and `prefer-direct` consider progress, RTT, loss,
recovery, packet size, transport stalls and recent failures. A quality
switch requires sustained benefit. A small successful probe doesn't
outweigh repeated loss of full-sized packets.

`conn.Paths()`, `conn.CurrentPath()` and `path.Stats()` provide the
local view. `path.Switch()` changes the preference for new packets.
Packets already constructed keep their path. A remote preference is
advisory; no election, acknowledgment or control request is needed.

Known invalidation takes effect immediately. For silent loss, QUIC
looks for two data probe timeouts separated by another ACK-eliciting
transmission, plus a fresh response from an alternative. ACKs showing
new progress cancel that check. Duplicates don't.

Congestion belongs to the path that sent the packet. The ACK may have
taken another path home. An ACK on R7 for a packet sent on R11 tells
us nothing about R11's ability to carry the reply.

### Losing every path

Return to Alice's transaction. PostgreSQL has committed, but the reply
hasn't reached her laptop. Wi-Fi disappears and none of the alternative
paths work.

```text
  Connector              Relay R7             Publisher        PostgreSQL
      |                     |                     |                 |
      |--- COMMIT ------------------------------->|--- COMMIT ----->|
      |                     |                     |<-- success -----|
      |                     |                     |                 |
      X                 Wi-Fi lost                |                 |
      |                     |                     |                 |
      |                 Cellular                  |                 |
      |                     |                     |                 |
      |--- REGISTER ------->|                     |                 |
      |                     |--- OFFER ---------->|                 |
      |                     |<-- ACCEPT ----------|                 |
      |<-- REGISTERED ------|                     |                 |
      |<========== QUIC path validation =========>|                 |
      |<========== original reply, stream 4 ======|                 |
```

The session stays confirmed with **zero usable paths**. It stops
admitting new work and retains the original sockets, stream offsets,
FINs and buffered data. All deadlines keep running, including on
[half-closed connections](#finishing-a-connection).

The connector asks R7 for a new forwarding entry over cellular. The
publisher checks the new source against current policy and approves
the replacement binding for the existing session. Establishing that
replacement path is **path repair**. Delivering the original reply
after QUIC validates the path is **recovery**. QUIC knows which bytes
are missing by their stream offsets.

If the service allows Wi-Fi but rejects the cellular IP, only that
path is excluded. Another independently approved path could still
carry the reply. If Alice herself loses access, every path in her
session stops carrying traffic.

With a known publisher registration and current permission, path repair
takes **zero control requests**. Ingress uses the same exchange whether
the session carries one visitor or 10,000. A change to the ingress IP
doesn't change any visitor's IP.

What can recover depends on which channels still work:

| Reachable channel | What it can do |
| --- | --- |
| None | Local cancellation, expiry and backpressure still work. |
| The original direct pair | Resume if the path binding, addresses, consent and permissions survived. Existing STUN checks can continue. |
| Relay management | Establish a new relay path even while the session's control stream is stalled. The publisher can restore its own registrations independently. |
| Control HTTPS | Look up reported publisher registrations for this exact service run immediately. Renew when due. |
| A validated QUIC path | Recover application data and session control messages. Exchange fresh ICE credentials if needed. |

The distinction matters when the only path was direct. Existing consent
checks can continue without stream 0. A fresh ICE negotiation needs a
working QUIC path. If the old pair is gone, a relay may be the only
way back.

### Writing during an outage

`Write` can accept bytes while the path is down, up to the space
available in QUIC's bounded buffers. When they're full, the writer
blocks. A socket bridge then stops reading more data, so backpressure
reaches the original TCP sender. tnl keeps no second recovery buffer.
When QUIC resumes delivery, blocked writers can make progress again.

A successful write means the transport accepted the bytes. It doesn't
prove the publisher or target received them. The caller can reuse its
input buffer as soon as `Write` returns. If the session dies after
accepting 256 KiB of a 1 MiB write, `Write` returns `262144` and the
error. tnl never sends the remainder on another session.

### When recovery ends

Repair never resets an application, permission or drain deadline.
For example, a permission write and the subsequent reply wait each
start with a ten-second limit. Path loss during one of those waits can
extend it to at most 30 seconds **from that wait's start**.

```text
  Start       Path loss    Ordinary limit                   Absolute cap
    0 s ───────── 8 s ──────── 10 s ──────────────────────────── 30 s
                                 |
                                 └── if permission ends at 12 s, stop at 12 s
```

Loss at second 11 can't reopen a wait that expired at second 10.
There is no general 30-second reconnect allowance.

After sleep the endpoints recheck elapsed time, leases, permissions,
keys, registrations and consent before the first packet. A paused
monotonic clock or wall-clock rollback can't extend a grant.

When there isn't enough path credit, capacity or time to recover, the
affected work fails. The same applies if QUIC closes or the original
backend dies before the reply can be recovered. The publisher never
sends a second `COMMIT` to find out what happened to the first.

### Opening after session loss

Alice's service handle can outlive its QUIC session. While the session
is live but has no usable paths, it repairs them. Once the session
ends, its streams end with it. A later `service.Open(ctx)` can establish
a fresh, independently authorized session to the same selected run.

```text
  Service handle: db, run 17
      |
      +-- Session A, closed      stream 4: COMMIT outcome unknown
      |
      +-- Session B, confirmed   stream 4: new connection, new backend
```

If 100 callers open connections at once, they share one establishment
attempt. Each keeps its own deadline. Canceling one wait doesn't cancel
setup that others still need. Each successful caller gets a separate
admitted stream.

The handle can't silently switch runs. If run 17 has withdrawn, new
opens fail. Selecting another run requires a new `Connect`. A closed
handle can't start a session, and a new session can't restore revoked
access or retry an earlier application operation.

### The boundary with quic-go

tnl uses opt-in [multipath QUIC](https://www.rfc-editor.org/rfc/rfc10069.html)
on top of [QUIC](https://www.rfc-editor.org/rfc/rfc9000.html),
[QUIC TLS](https://www.rfc-editor.org/rfc/rfc9001.html) and
[loss recovery](https://www.rfc-editor.org/rfc/rfc9002.html).
tnl owns path authorization and the mapping to physical connections.
QUIC owns packet and stream recovery.

| Interface | How tnl uses it |
| --- | --- |
| `EnableMultipath`, `ConnectionState().Multipath` | Request multipath and check the negotiated result before admission. |
| `InitialMaxPaths` | Includes path 0. In the fork, zero selects two paths and the maximum is nine per connection. |
| `AddPathTo`, `Probe`, `Switch` | Create, validate and select separately. Path creation alone doesn't establish the pre-probe binding. |
| `CurrentPath`, `Paths`, `Stats` | A live session can have no current path and no usable alternatives. Unknown preference and unassigned ID are distinct states. |
| `Disable` | Stop local use irreversibly, even on the last path. An in-progress write can finish. |
| `Close` on a path | Retire it when another path works. `ErrLastPath` protects the last usable path. The caller still owns its transports. |

QUIC coordinates key updates and aggregate key usage across all paths.
It uses path-aware nonces and accounts for failed authentication.
Key updates and connection close use the largest applicable probe
timeout (PTO). CID retirement follows the issuing path's three-PTO
window. IDs still draining are distinct from the limit of eight pending
retirements.

## Access control

A working path means two endpoints can exchange packets. Whether they
may open a connection, send a request or finish an existing transaction
depends on the permissions in force at that moment.

```text
  Run permission + service policy
      |
      +-- Connector session: Alice's device
      |     +-- stream 4: database connection
      |     +-- stream 8: database connection
      |
      +-- Ingress session: enrolled ingress process
            +-- stream 4: visitor A, own permission
            +-- stream 8: visitor B, own permission
```

Revoking Alice's device stops both of her database connections.
Revoking visitor A leaves visitor B running. Withdrawing the run stops
new admissions on both sessions while eligible existing work finishes.

### Opening a stream

The initiator sends `OPEN` on the new stream and waits for an explicit
result. The publisher checks the current run, service identity, session
permission, source, policy, target readiness and capacity.

```text
  Connector   Opening ──────────────────> Admitted ──> Closing ──> Closed
  Ingress     Opening ──> Negotiating ──> Admitted ──> Closing ──> Closed
```

`Opening` and `Negotiating` are internal. Only an `Admitted` connection
exposes `Read`, `Write`, `CloseWrite` and `Close` to the application.
Refusal, cancellation, failure or expiry at any earlier step goes to
`Closing` for cleanup. A failed `Open` never hands out the stream.

| | Connector | Ingress |
| --- | --- | --- |
| Who has authenticated? | One device, workload or registered key | The ingress process |
| What does `OPEN` carry? | Opening signal and optional trace | Visitor ID, trusted source, destination and required evidence |
| What does acceptance permit? | Application traffic | Bounded visitor setup, including TLS |
| Who authorizes the user? | The publisher checks the identity bound to the session. | The publisher checks each visitor separately. |

An explicit opening matters for server-first protocols. Once a connector
stream is accepted, an SSH server can send its greeting without waiting
for a request byte. An implicitly opened QUIC stream, on the other hand,
doesn't give the publisher enough information to dial a target.

For a connector, the session already supplies the identity, service and
run. A new stream costs no control request or signature. `OPEN` carries
no path binding revision: it can leave over Wi-Fi and the answer can
arrive over cellular. Both paths must pass their own checks.

For ingress, the visitor's IP and port come from the accepted socket
or a trusted external PROXY connection. Ingress sends them once inside
`OPEN`. Neither a visitor's `X-Forwarded-For` header nor a relay switch
can change them.

```text
  Ingress                                                   Publisher
     |--- stream 4: OPEN(A, 203.0.113.8:51000, shop) ---------->|
     |--- stream 8: OPEN(B, 198.51.100.7:9200, shop) ---------->|
     |<-- stream 4: setup accepted -----------------------------|
     |<-- stream 8: setup accepted -----------------------------|
```

The publisher limits incomplete openings by streams, bytes and time.
A slow header can't block the accept loop. Once the opening is valid,
the publisher counts pending HTTP setup by run, ingress session and
source, enforcing the source limit across sessions. If the limit is ten,
the publisher can reject visitor eleven before receiving any TLS bytes.

The connection moves from `Negotiating` to `Admitted` when the publisher
authorizes the visitor and both endpoints confirm capacity using `CAPACITY`.
Ingress owns the public socket and local limits. The publisher owns
target capacity. HTTP still checks [each request](#http-requests).
The visitor keeps the same slot across path changes. Duplicate visitor
IDs can't create a second target or consume another slot, even if a late
opening arrives on a different stream after close.

### HTTP requests

For `https://shop.example.com/checkout`, ingress finds the service by
hostname and forwards the original TLS handshake. The publisher presents
the certificate, checks the request and sends it to the web app.

```text
  Browser                    Publisher                Control          App
     |--- GET /checkout -------->|                       |              |
     |    + browser cookie       |--- session + host --->|              |
     |                           |<-- permission --------|              |
     |                           |--- GET /checkout ------------------->|
     |<-- HTML ------------------|<-- 200 OK ---------------------------|
     |--- GET /app.js ---------->| check locally         |              |
     |                           |--- GET /app.js --------------------->|
     |<-- JavaScript ------------|<-- 200 OK ---------------------------|
     |--- WebSocket upgrade ---->| check locally         |              |
     |         quiet socket      |--- renew when due --->|              |
```

The diagram shows the HTTPS endpoints. Ingress and any relays between
them forward the encrypted request.

The browser keeps an opaque cookie. The publisher caches a signed
visitor permission for the exact browser or share session, service and
hostname. Two visitors sharing an ingress session can have different
permissions.
Concurrent requests for the same missing entry share one read-only
lookup. Each request, including each HTTP/2 stream, still gets its own
host, policy, IP, capacity, permission and deadline checks.

The publisher renews an active permission once when due, even for a
quiet WebSocket or blocked response. When the last request finishes,
renewal stops. A later request can reuse a still-valid permission.
A different publisher needs its own decision from control.

| Credential | What it means |
| --- | --- |
| `__Host-tnl-browser` | A browser sign-in tied to the identity, applicable parent login session, company access and host. Maximum 24 hours. Logout revokes it. |
| `__Host-tnl-share` | A share session obtained by redeeming a share link. Its rights depend on the original share, issuer and captured services. |
| `Tnl-Visitor-Token` | An opaque share token for one public HTTP service. The ID alone can't select a cached permission. |
| Client certificate | Proof of the device or workload key on this TLS connection. The publisher separately checks current service access. |
| None | Anonymous access if current service and hostname rules allow it. No browser session lookup. |

An invalid credential can't silently fall back to anonymous access.
The publisher limits pending lookups, request rates and cache memory
even for invented cookies. It strips tnl credentials before forwarding
and preserves the application's own cookies and authorization headers.

#### Share links and share tokens

A **share** gives revocable, expiring access to a fixed set of services.
The CLI and dashboard manage two kinds of share credentials:

```text
  Browser   https://shop.example.com/__tnl/share/shr_<id>.<secret>
  Script    Tnl-Visitor-Token: tnl_visitor_<id>.<secret>
```

The secret is 32 random bytes. Control stores its hash. Redeeming a
**share link** creates a share session, sets a separate cookie and
redirects without the link secret. A script sends its original **share
token** until expiry or revocation. Control signs the short-lived visitor
permission. Neither share grants connector or management access.

Browser sign-in, including `tnl auth browser`, and cross-host share
redemption use the same one-use ticket exchange. A short-lived ticket
names the service, intended host, return path and eligible runs.
Control verifies the redeeming run and consumes the ticket once across
replicas. A lost reply doesn't make it reusable. Later checks and
logout need only the browser or share session's authenticated binding
to the service and host.

Control checks the full set of services captured by a share. If a share
covers `api` and `dashboard` and its issuer loses rights to `dashboard`,
the share also stops working on `api`.

#### Forwarding responses

Connector and ingress use the same publisher HTTP handlers. The publisher
preserves compression negotiation, response bytes, cache behavior, content
security policy and validators. It filters reserved tnl fields without
rewriting application HTML.

An OAuth redirect needs an extra check. Before releasing the redirect,
the publisher validates `Location` against the request and the `HTTPRun`
that handled it, then saves the callback route. An invalid redirect
fails without being rewritten.

### Native visitors

For public PostgreSQL or MySQL, the publisher obtains one permission
per visitor. On an established ingress session, successful admission
costs **one control request from the publisher and none from ingress**.

```text
  Ingress                       Publisher                       Control
     |--- OPEN(A, source, db) ----->|                              |
     |                              | reserve a run slot           |
     |<-- setup accepted -----------|                              |
     |<== protocol setup and TLS ==>|                              |
     |                              |--- authorize certificate --->|
     |                              |<-- signed permission --------|
     |<-- same permission ----------|                              |
     |--- CAPACITY accepted ------->|                              |
     |<===== database traffic =====>|                              |
     |                              |--- renew when due ---------->|
     |                              |<-- signed update ------------|
     |<-- verified update ----------|                              |
```

The publisher reserves a run slot before accepting native setup.
If two ingress processes see one remaining slot, only one can take it.
`Negotiating` allows only bounded protocol setup and authentication.
For MySQL, the publisher may need to dial the backend and forward its
greeting before the client can present a certificate. The greeting
commits the choice of backend. It doesn't authorize a query.

The publisher verifies key possession. Control checks the certificate,
identity, parent access, source, public endpoint, pool, port, ingress
lease and session permission against the exact publisher and service
run. Both endpoints verify the visitor permission. The publisher matches
it to the visitor's TLS connection. Ingress matches it to the accepted
socket and confirms local capacity. Application access requires both
decisions.

The publisher renews the permission under PostgreSQL `READ ONLY` and
passes the update to ingress. A missed update leaves the recipient's
old deadline in force. Neither renewal nor repair reserves capacity
again. Closing the visitor requires no control call.

### Client certificates

HTTP and native clients use the same service-scoped **client
certificates**. The visitor CA certifies an identity and a public key.
TLS proves the client holds the key. A separate signed permission
determines what it may do now.

Device certificates last at most seven days, workload certificates at
most six hours, subject to earlier deadlines. Renewing a permission
requires neither a new certificate nor a TLS handshake.

On reuse, control checks the key, signing request, device or workload
session binding, service, current access, validity and revocation.
Returning an identical valid certificate needs no write or issuance
event. A newly authenticated device session can update its binding once
without extending the old proof.

Two native connections using one certificate need two visitor
permissions. HTTP connections can reuse a matching cached decision,
but each must prove possession in its own TLS handshake.

### Continuous authorization

Control checks the caller's credential, the applicable grant or
assignment and current policy. It signs a permission that the recipient
can verify locally. The default permission lasts **120 seconds from
the time control checks access**. Renewal normally starts around 60
seconds, with jitter, and earlier for shorter permissions.

```text
  12:00:00      12:00:10            12:01:00                  12:02:00
      |             |                   |                         |
      |--- P1 ------+-------------------+-------------------------|
      |             |                   |                         |
   access       manager             renewal                   last P1
   granted      revokes Alice       refused                   expires
```

Control refuses new permission as soon as Alice loses access. An
endpoint that learns of the denial stops her work immediately. An
endpoint that never receives the denial stops by its last accepted
deadline. Even a client withholding the renewal refusal can't extend
that deadline.

The same rule bounds a control outage. If control disappears a minute
into a full permission, the session has about a minute left. A cached
decision can still serve eligible requests. A cold lookup can't succeed.

Each deadline applies independently. If Alice's login session expires
at 12:01:40, a permission issued at 12:01:30 can last at most ten
seconds. A relay allowed to serve until 12:05 can't lend her the
difference.

An accepted permission is immutable. Each recipient tracks its own
decision separately from the work of obtaining the next permission.

```text
  Permission P1        Current ──┬──> Replaced   P2 accepted here
                                 ├──> Expired    Deadline reached
                                 └──> Revoked    Denial known here

  Renewal              Idle ──> Requesting ──> Confirming ──> Idle
```

All three endings for P1 are permanent. A `candidatePermission` from
control can't authorize traffic. Only acceptance makes P2 a
`currentPermission` and replaces P1 at that recipient. While a request
or confirmation is outstanding, P1 still has its original limits.

Run, session and visitor permissions share a renewal implementation.
It schedules requests with jitter, retries transient failures within
the deadline, cancels obsolete work and rejects stale results. Each
permission supplies its own authority checks and acceptance operation.
`Confirming` can be a local check. A
[session renewal](#one-renewal-per-session) requires the publisher's
explicit acceptance. Forwarding permissions follow that decision
without a separate renewal at control.

### One service policy per run

The publisher uses one service policy for connector, ingress and all
hostnames on the run. It contains access modes, IP rules, host and alias
restrictions, endpoint and trust revisions, verification keys and
deadlines. Access to the main hostname needn't apply to an alias.

On run renewal, control verifies the run token, publisher generation
and current authority. It returns a signed run permission and either
confirms the installed policy or supplies its replacement. The publisher
applies both together and rechecks affected work. It can skip intermediate
policy versions, but it can't bridge an expired permission.

Individual identities and their parent credentials have separate records.
If 10,000 workloads could reach a service and three are connected, the
publisher needs three active decisions. Revoking one device doesn't
rewrite the service policy. Changing an IP rule does.

At each endpoint, the streams in a session share one view of its
authenticated identity, accepted permission, approved paths, policy
and deadlines. Renewing the session or replacing a path binding doesn't
require visiting every open stream.

Operations recheck access after blocking reads and before exposing
bytes, writing, handing off a target or half-closing. The checks cover
buffered I/O and TLS. On denial, the owner invalidates the shared view
before waking and canceling affected operations.

For HTTP over a connector, source evidence belongs to the request.
Its bytes may arrive over two approved paths and the response may
leave on a third. The response path alone can't establish the source
for admission or audit.

### One renewal per session

A session carrying 100 streams over two relays needs one control
request, one update on stream 0 and two forwarding updates. A
direct-only session needs no relay updates.

```text
  Initiator              Control              Publisher              R7 / R11
      |--- renew P1 ------->|                      |                     |
      |                     | check current rights |                     |
      |<-- signed P2 -------|                      |                     |
      |--- stream 0: P2 -------------------------->|                     |
      |                          check P1, accept P2 once                |
      |<-- accepted P2 ----------------------------|                     |
      |                                            |--- signed scope --->|
```

**Control signs a candidate.** The initiator presents P1 and signs
the session ID, owner, credential revision, authority revision and
absolute requested deadline. Control checks the unexpired permission
against a current view of the subject, parent, service, endpoint,
publisher, lease, retirement and withdrawal. It doesn't need a list
of paths.

If the underlying facts changed but access continues, control returns
the current authority revision without granting more time. The initiator
can sign a fresh request while P1 is still valid. An exact retry keeps
the original revisions and deadline, so extending a parent credential
can't make a delayed request more powerful.

**The publisher accepts one successor.** Two control replicas can issue
different candidates for the same generation. Only the live publisher
knows which one took effect.

```text
                      accepted
                +──── P2a ──────────> P3 must name P2a
  P1 ───────────+
                +──── P2b             stale once P2a wins
```

The publisher matches the exact signed predecessor and successor.
Repeating P2a is harmless. P2b can't replace it, even if P2b expires
later. A P3 naming P2b would also fail.

The session keeps bounded evidence of the accepted decision, one
outstanding update and at most one replaceable newer candidate. If an
update depends on a newer service policy, it can wait only within the
existing deadline.

**The publisher updates each relay.** The forwarding permission comes
from the same signed session authorization. After accepting P2, the
publisher sends each relay only the signed forwarding scope and
absolute cutoff over its relay connection. There is no separate
renewal at control for each path. The relay doesn't need either
endpoint's private credentials or visitor details. A slow relay can't
hold up the others.

Suppose P2 lasts longer than P1 and the acceptance reply is lost:

| Last completed step | Initiator | Publisher | R7 | R11 |
| --- | --- | --- | --- | --- |
| Control returned P2 | P1 | P1 | P1 | P1 |
| Publisher accepted P2 | P1 | P2 | P1 | P1 |
| R7 received its update; R11 is unreachable | P1 | P2 | P2 | P1 |
| Initiator confirmed the exact acceptance in time | P2 | P2 | P2 | P1 |

R11 stops forwarding at P1's deadline. If an update instead shortens
access, each recipient that learns of the shorter deadline enforces it.
A delayed success can't undo denial or revive an expired permission.

### Revoking a grant

```sh
tnl share service list db
tnl share service revoke db <access-id>
tnl share revoke <share-id>
```

The second command revokes a particular grant or invitation. The third
revokes the entire share. The list shows who has access, not who used it.

Each operation stays tied to the grant that admitted it. Another grant
for the same person can authorize new work but can't silently take over
an existing connection. Revoking and recreating a grant under the same
name can't bring that connection back.

## Connection and publisher lifetimes

Path repair keeps the same session. Handoff sends **new** work to
another service run. Existing connections stay on their original run
and backend.

### Failure semantics

Three events can happen at different times. **Commitment** fixes the
backend. **Admission** permits application work. **Ownership transfer**
gives a successful `Open` result to the caller. A MySQL greeting can
commit a visitor to a backend while the connection is still negotiating.
The publisher can admit a connector stream before the caller has seen
the answer.

| What changed? | Work still in setup | Admitted work |
| --- | --- | --- |
| [Relay drains](#draining-a-shared-relay) | Stop using that path for setup. Committed work can wait for repair within its original deadline. | Only eligible ingress work can use drain grace. |
| [Service run withdraws](#handoff-between-publishers) | Cancel all unadmitted work on this run, even after a greeting. | Finish while authorized, at most until the original cutoff. |
| [Target becomes unready](#target-readiness) | Cancel pending negotiations and refuse new work immediately. | Keep working on functioning backends. |
| [Session dies](#opening-after-session-loss) | Fail pending opens on that session. | Original streams fail. Only new work can use a fresh session. |
| [Caller cancels setup](#setup-and-cancellation) | Stop the caller's attempt and clean up. | Abort an accepted connection if cancellation won before transfer. After transfer, setup cancellation has no effect. |

Apply every relevant restriction. Repairing a path can't make a
withdrawn run admit a pending visitor. A known denial stops affected
traffic immediately, even during drain.

The publisher makes the final admission decision for both connector
and ingress. It orders this decision against withdrawal, checking the
current run, authorization, target readiness and capacity together.
Ingress confirming `CAPACITY` is necessary for a visitor, but it can't
override a withdrawal that won at the publisher.

```text
  Admission wins                   Withdrawal wins
  CAPACITY confirmed               CAPACITY confirmed
  Negotiating -> Admitted          Serving -> Withdrawn
  Serving -> Withdrawn             Negotiating -> Closing
  Finish within the cutoff         Cancel setup and release the slot
```

This ordering is local to the publisher. It adds no control request or
round trip. An uncommitted opening can get an explicit retryable refusal.
Once committed, the operation must stay on its original backend or fail.

### When a retry is safe

```text
  No OPEN sent                 OPEN sent                  Work committed
       |                           |                            |
  Can skip a full run       Await this result            Stay on this stream
                                   |
                        Explicit retryable refusal
                        before any commitment?
                             yes         no or unknown
                              |                |
                       Ingress may       Recover the reply
                       try another run   here or report failure
```

Ingress can retry another eligible run after `OPEN` only on an explicit
retryable refusal before commitment. It keeps the original visitor,
source, destination and deadline. A connector's `Open` always stays
with the selected publisher.

An accepted prefix of the visitor's inspected TLS bytes or a server-first
MySQL greeting is already a commitment. A timeout, reset or lost answer
isn't a refusal. Repeating work that might already have executed is
**replay**. It could open a second backend or execute the same request
twice.

Cancellation covers the entire setup, including the point where a TLS
handshake succeeds. A late success must clean up its own socket without
reopening the operation.

### Finishing a connection

A **half-close** ends one direction and leaves the other open. Each
endpoint tracks its send and receive directions independently:

```text
  Send       Open ──> Finished (CloseWrite)  or Reset
  Receive    Open ──> Finished (clean EOF)   or Reset
```

Suppose a client uploads a file and waits for the server to return its
checksum. The client finishes writing so the server knows it has the
whole file. The connector and publisher pass that signal along:

```text
  Client          Connector          Publisher          Target
     |--- TCP FIN --->|                  |                 |
     |                |--- QUIC FIN ---->|                 |
     |                |                  |--- TCP FIN ---->|
     |<--------------- checksum and clean EOF -------------|
```

The connection stays `Admitted` while the client waits for the reply.
`CloseWrite` ends local writes immediately, even during path repair.
It doesn't wait for a network acknowledgment. Subsequent writes fail
and repeated calls to `CloseWrite` return the original result. Receiving
clean EOF first leaves the send direction open.

QUIC preserves the final size and recovers missing bytes and the FIN on
the same stream. A half-close starts no extra timer and releases no
capacity. During repair, `Read` can return buffered, authorized bytes
or wait for more within the existing deadlines. If the session dies
before the reply finishes, reads return any remaining authorized bytes
and a transport error. A truncated stream must never look like clean EOF.

Stream 0 carries completion messages after either data direction ends.
A FIN alone can't tell the publisher whether the other endpoint consumed
the reply or whether the target finished cleanly.

**Connector.** `conn.Close()` interrupts blocked I/O. It never reads and
discards the rest of a reply for the caller. If both directions finished
cleanly and the caller consumed the reply through EOF, the connector
uses `COMPLETE`. If the caller stops during an upload or leaves unread
reply data, the connector uses `ABORT`.

```text
  Connector                                            Publisher
      |--- stream 4: request, FIN ------------------------>|
      |<-- stream 4: reply, FIN ---------------------------|
      |--- control: COMPLETE(4) or ABORT(4) -------------->|
      |                          wait for target, copies and callbacks
      |<-- control: RESULT(4, purpose, outcome) -----------|
      |--- control: OBSERVED(4, purpose, outcome) -------->|
```

The operation has one terminal decision, even if a reset arrives before
`ABORT`. The result preserves the original cause and any independent
cleanup errors. `OBSERVED` confirms the connector saw that exact
result. A missing result, a missing observation, loss of the session
and confirmed failure are distinct outcomes.

The exchange gets at most five seconds from entry, subject to earlier
deadlines. A path switch or permission renewal doesn't restart it.
An intentional abort with successful cleanup returns `nil` from `Close`.
Cleanup failures and missing required remote confirmation remain errors.
Closing a connection doesn't close its siblings.

**Ingress.** Ingress sends `DRAINED` as soon as it reads or drains the
publisher's reply through clean EOF. It doesn't wait for the public
socket to close.

```text
  Ingress                                              Publisher
      |<-- stream 8: final reply bytes, FIN ---------------|
      |    read through EOF                                |
      |--- control: DRAINED(8) --------------------------->|
      |--- stream 8: remaining upload, FIN --------------->|
```

Here the publisher finished sending first. It can record `DRAINED`
and keep reading the upload. The event proves consumption by ingress,
not by the visitor. A QUIC ACK, known final size or reset can't replace
it. On full close the publisher uses the recorded event or waits for
it within the drain limit, initially seven seconds or any earlier
deadline.

Both roles reserve space for completion at admission. The operation
owner retains the required state even after QUIC releases the data
stream. Session shutdown waits for pending completion work. The stream 0
reader dispatches events without blocking on an application socket.
Cancellation of one operation can't truncate another control message
or alter the shared stream's deadline.

During `Closing`, the owner joins the copies, target work and callbacks
and finishes the bounded completion exchange. It releases capacity once
and enters `Closed`. That state tells the caller cleanup finished. The
outcome can be success, failure, cancellation or unknown. A late event
can't allocate new state, override a failure or release a second slot.

### Session creation and retirement

A `SessionID` identifies at most one end-to-end QUIC connection. It
stays the same when QUIC rotates connection IDs or switches paths.
Connector operations are `create`, `renew` and `retire`. A network
change keeps the same owner. Restarting the connector creates a new one.

Control commits the first permission, owner and temporary retry evidence
together. The evidence lets it recover an exact creation retry and
reject conflicting attempts. Ordinary renewal checks the signed current
permission and live access facts without refreshing a creation row.

```text
  12:00   Create a session and retain evidence for creation retries.
  12:01   Renew using the current permission. Repeat every minute.
  12:05   Example retry window ends. Creation evidence can expire.
  12:06   Renew the same session without a creation row.
  12:07   Replace a path binding locally.
  18:00   Laptop crashes just after renewal. No retirement arrives.
  18:02   The last full permission expires.
```

The retry window here is illustrative. Safe deletion accounts for clock
differences, outstanding permissions and decisions still in flight on
other replicas.

The connector captures proof for exact-owner retirement while the
signer is available. It can then retire that session after sign-out or
serving expiry. A sibling using the same identity can't retire it.
Control retains retirement evidence until an old request can no longer
take effect. No stored row or signed permission can reconstruct a lost
QUIC connection.

### Handoff between publishers

```text
                           Service: db
                          /           \
                 admitted work       new connections
                       |                    |
                 draining run A        ready run B
                original session       new session
                 original socket        new socket
```

When A announces `StopServingBy`, it stops admitting immediately.
The run is `Withdrawn`. **Draining** describes the eligible work still
finishing on A. Those operations can renew and finish until the earliest
applicable deadline. At the cutoff, A stops any remaining work and
finishes cleanup. Control stores the withdrawal time and the first
cutoff on the run. A delayed renewal, target recovery or failed
replacement can't reverse that decision.

The publisher applies the cutoff at the unit of work it can admit.
Connector and ingress use the same handlers.

| Protocol | What can finish on A after withdrawal? |
| --- | --- |
| HTTP/1.1 | Finish admitted requests, then close. A persistent connection doesn't admit the next request. |
| HTTP/2 | Send a graceful `GOAWAY` and finish admitted requests. Each new request needs its own admission. |
| WebSocket | Keep an admitted upgrade running. Refuse new upgrades. |
| Server-sent events | Continue the admitted streaming response. |
| PostgreSQL, MySQL and raw TCP | Keep the admitted connection on its original socket. Refuse new connections. |

For example, a database client can send `COMMIT` after withdrawal.
It can even start another transaction on that admitted connection.
tnl doesn't parse SQL to decide which statements may run. The original
cutoff and ongoing authorization still bound the connection.

A publisher pin still applies during handoff. If a caller pinned A,
B can't silently take its place. A newly selected run must prove its
own identity and assignment even if it shares A's hostname and certificate.

Replacing the service certificate also requires a freshly authenticated
session for new work. Admission checks the installed certificate
revision, hostname, trust and validity, including after TLS resumption.
Existing work stays on its original session while its own access remains
valid.

### Restarting one replica

Each publisher replica has its own durable identity. A restart keeps
the same `PublisherID` and claims a new publisher generation.

```text
  Process A    Unclaimed ──> Owned ──> Replaced ──> Released
                               |                       ^
                               +──── normal release ───+
```

This is one process's claim on the identity. A process can own several
service runs. Closing one run doesn't release ownership. A replacement
gets its own claim. Releasing the old claim can't release the new one.

Control compares the expected `PublisherGeneration` and advances it
atomically. If two processes try to replace generation 7, one wins.
Retrying the winner's request returns generation 8 again.

Taking ownership and admitting work happen at different times. The
previous process may be disconnected from control but still serving
an authorized session over direct UDP.

```text
  12:00:00   A, generation 7, receives permission through 12:02:00.
  12:00:05   A loses contact with control.
  12:00:10   B claims generation 8 and starts preparing.
             Control stops granting A new admission authority.
  12:02:10   B can admit if ready, even without hearing from A.
```

If A confirms it stopped admitting, B can admit sooner, even while
A finishes existing work. Otherwise B waits 120 seconds from replacement.
A might have renewed just before ownership changed. The wait never
extends A's own permission.

If C replaces B, B's confirmation can't clear an unresolved A.
A stale process can't renew, reclaim ownership automatically or withdraw
its successor. Other independent replicas can continue serving.

### When a publisher disappears

Losing the last reported publisher registration creates an ambiguity:

```text
                         Last listing disappears
                          /                   \
             Live direct-only publisher     Crashed publisher
             renews with read-only checks   sends nothing
                          \                   /
                    Same ordinary database history
```

A live publisher can renew indefinitely over HTTPS without a database
write. Waiting two minutes from the last listing therefore can't tell
control whether it's safe to reclaim the run.

An authorized session with a working direct path can still admit new
work with **zero connected relays**. A new caller may have no way to
discover the same run. If the direct path also fails, the session stops
admitting and tries to restore connectivity. Neither event by itself
withdraws the publisher.

Control reclaims an abandoned run through a bounded cleanup attempt.
These states describe control's cleanup record, independently of the
publisher's service run lifecycle:

```text
  Retained ── persistently undiscoverable ──> Cleanup pending
      ^                                              |
      └──────── current owner contests in time ──────┤
                                                     |
                                       deadline, recheck and commit
                                                     |
                                                  Retired
                                                     |
                                    outstanding obligations end
                                                     |
                                                  Released
```

The attempt names the run, publisher generation and a fixed deadline
that allows a live owner to reach its next renewal and retry. That
owner can contest this specific attempt. The contest is an exceptional
write. It changes neither access, readiness nor the guest deadline.

Control orders the contest and retirement across replicas. If retirement
wins, issuance stops and a late contest can't resurrect the run.
Permissions already issued, certificates, DNS changes, domains and
ports can each outlive the process. Their resources are released only
when those obligations end.

### Guest demos

`tnl publish --demo` obtains a trial credential. The CLI generates the
publisher key and a 32-byte share link secret. Control checks the
trial, observed source and one-active-demo limit, then allocates a
restricted loopback HTTP service, enrolls the publisher and creates
the share in one operation. The CLI builds the link locally from the
secret; control receives its hash.

```text
  Trial issued ──────────────────────────────────> hard stop after 72 hours
        |
        └── setup ── 12:00 ──────── 12:05 ──────── 12:15 ──────── 12:20
                     first ready    stop           restart        demo ends
                     |<───────── 20 continuous minutes ──────────>|
```

The earlier deadline wins. Restarting at 12:15 leaves at most five
minutes. Downtime and replacement never reset the clock. The same
deadline limits existing permissions, including quiet WebSockets.
The original key, secret and operation ID let the CLI recover a lost
allocation reply without consuming another trial.

## Infrastructure

Infrastructure decides how many processes to run and where to place
them. Control decides which endpoints a process may serve. Publishers
and initiators choose which of those endpoints to use.

Starting another relay makes it available for discovery. It doesn't
move an existing connection or require control to assign publishers
to the new relay.

### One control origin

Connectors, publishers, ingress and relays use the same verified HTTPS
origin. Hosted control is `https://control.tnl.dev` behind a TCP load
balancer. A self-hosted deployment supplies its own origin.

An internal client can dial a private IP while retaining the public
hostname, TLS verification and authorization checks. The load balancer
passes TLS through to control. No intermediary needs a plaintext HTTP
hop. A standalone deployment can make trusted in-process calls.

### Publisher enrollment

A local publisher generates its signing key and registers the public
key under the user's login. Control returns the publisher identity,
key ID and grant. A local writer lock protects the pending key so a
lost reply can be recovered with the same identity.

A remote machine can enroll with a privately delivered one-use secret.
The destination generates its own key. Retrying enrollment can recover
the result but can't enroll another key.

For a deployment with several replicas, the creator generates an
enrollment secret and sends control its hash, captured service IDs and
protocols, member limit and expiry. Each replica enrolls a distinct
key. Retrying the same operation can't spend another place, reset the
limit or extend the deadline.

The publisher checks saved credentials locally when loading them.
Control checks live authority on each signed operation. The signature
covers the origin, action, scope, inputs, freshness and retry identity.
Management, publishing and connecting are separate rights. Rotation
requires approval from the current owner, proof of the new key and
atomic retirement of the old one.

`tnl publisher current --check` makes an explicit live check. Ordinary
use signs the actual operation without exchanging the key for a
temporary bearer token.

### Ingress and relay enrollment

Ingress and relay processes are disposable. Each starts with a scoped
enrollment key and generates a fresh run identity and signing key.
Control doesn't need an inventory of future machines.

```text
  Infrastructure           Ingress or relay                   Control
       |--- config, scope key --->|                               |
       |                          | generate process key          |
       |                          |--- enroll registration ------>|
       |                          |<-- credential for this run ---|
       |                          |--- register when ready ------>|
       |                          |<-- lease and revision --------|
       |                          |--- renew revision ----------->|
       |                          |<-- deadlines and progress ----|
```

The enrollment key limits the role, pool, permitted names, addresses,
ports, transports and any regional restrictions. For example, a key
for one child label of `a7.tnl-aws.dev` can't create an ingress or a
relay under `b4.tnl-aws.dev`. A leaked key can enroll more processes
within its actual scope. Enrollment doesn't attest to the machine.

The in-memory run credential authorizes only that process and its exact
registration. It can't enroll siblings or change the registration.
Rotating the enrollment key invalidates credentials derived from it.
Control authenticates the caller before decoding the enrollment body
and limits the amount of unauthenticated work.

Ingress registers a pool and listeners. A relay registers endpoints
and a signing key. Ingress, native relays and Cloudflare relays share
one implementation for lease renewal, retries, deadline enforcement,
replacement, withdrawal and shutdown.

### Three deadlines on one lease

During `Starting`, the process enrolls and registers. It enters `Serving`
with a confirmed lease. Withdrawal moves it to `Withdrawn` immediately.
Only eligible existing work can finish. It reaches `Closed` after cleanup.
Startup failure can take it directly to `Closed`. Known revocation or
loss of serving authority stops affected work immediately.

```go
type InfrastructureRunID string
type LeaseRevision uint64

type LeaseRenewal struct {
    RunID         InfrastructureRunID
    LeaseRevision LeaseRevision
    StopServingBy *time.Time
}

type LeaseConfirmation struct {
    ObservedAt     time.Time
    LeaseExpiresAt time.Time
    ServingUntil   time.Time
    StopServingBy  *time.Time
}
```

```text
  Last confirmation      missed renewals            control unavailable
  12:00:00               :10     :20     :30                        12:05:00
      |-------------------+-------+-------|                             |
      |       listed while eligible       | successor may take over     |
      |------------------- local serving limit -------------------------|
```

* **Liveness.** Processes normally renew every ten seconds. After 30
  seconds without renewal, control stops selecting the process and a
  successor can take ownership.
* **Serving.** A separate five-minute limit bounds local service during
  an outage. The process can regain liveness only if it still owns the
  registration, hasn't withdrawn and remains allowed to serve. A lease
  gap invalidates old forwarding entries.
* **Withdrawal.** The process stops accepting new work immediately and
  reports `StopServingBy`. Neither a lost confirmation nor a later
  renewal can move the cutoff.

At 12:00:45 the process can still be `Serving` even though control no
longer lists it. If it still owns the registration, it can renew under
the conditions above. A replacement prevents that recovery. The process
matches each authenticated reply to the exact `InfrastructureRunID`,
registration and `LeaseRevision`. A late reply can't restore expired
serving authority or reverse withdrawal.

No lease extends a session, visitor or forwarding permission. The process
counts response latency from request start. Discovery progress travels
with the confirmation, but renewing a lease doesn't acknowledge missing
registration batches.

Control keeps leases in one narrow PostgreSQL table, separate from
role-specific registration data. One conditional update checks the
role, process, registration, run, revision and serving bounds. Control
confirms only after commit. If one replica renewed a lease through
12:00:50, another can't approve a takeover at 12:00:31.

### One relay implementation, two hosts

```text
                   Shared Go registration and forwarding
               leases, checks, scheduling, limits, accounting
                           /                       \
                  Native process               Go/WASM instance
                  UDP and WSS                  WSS only
                  a73f92bc.a7.tnl-aws.dev      e762ab31.c2.tnl-cf.dev
                  one addressable task         one named Durable Object
```

Each directory entry identifies one relay. Both endpoints must reach
the same relay run for the relay to install a forwarding entry. The
public relay address and a private relay address can lead to that same
run. Callers only receive addresses they're allowed to use.

The example domains are separate registered domains. This lets
Cloudflare manage its own names without requiring Enterprise subdomain
delegation. A self-hosted deployment can use a single relay. Two names
on one host don't protect against host failure.

**Native hosting.** On AWS, ECS scales tasks and capacity providers
scale hosts. Public labels follow the machine. A relay can keep its
`RelayID` across a restart, but gets a fresh `RelayRunID` and signing
key. An authorized ingress can use a private relay address while
verifying the same public name and relay run.
The exact DNS record survives through task exit.

Scaling uses fresh reports about host pressure, CPU, connection
utilization and verified idle capacity. The reporter ID distinguishes
restarts; it grants no authority. Infrastructure also owns placement
of public TCP ingress.

**Cloudflare hosting.** A Worker routes the WebSocket upgrades for one
hostname to the same named Durable Object. Each object runs one Go/WASM
relay with its own keys, lease, sockets and forwarding state. Objects
can share compiled code. A thin TypeScript host provides WebSockets,
`fetch`, timers, lifecycle events and trusted edge observations. Whole
batches cross the boundary; Go checks and regroups them.

```text
  Initiator     Edge + Worker        Named object      Edge + Worker   Publisher
      |-- WSS ------>|                     |                   |<-- WSS ------|
      |              |--- internal TLS --->|<-- internal TLS --|              |
      |<========================= end-to-end QUIC ===========================>|
```

The edge, Worker and object form one trusted WSS relay. On each external
upgrade the Worker requires TLS 1.3 and checks the negotiated group:

```ts
request.cf.tlsClientKeyExchangeGroup === "X25519MLKEM768"
```

Missing or unknown results fail the check. Native clients also enforce
the group. Browser WebSocket APIs don't expose it, so the accepting
side's observation matters. The edge source must belong to the actual
accepted socket. A caller-supplied address or internal proxy address
can't substitute for it.

Provider-internal TLS, outbound HTTPS to the hybrid-only control origin
and end-to-end QUIC are independent connections. Checking the
incoming upgrade establishes nothing about the others.

Deployment configures the named objects and starts each one. They
remain active and renew their own leases even while idle. A scheduled
Worker checks the fleet every minute and starts missing objects. It
can't extend a lease or reset a running object. If an object loses
memory, it needs a new run, key, lease and registrations. Forwarding
state doesn't survive through WebSocket hibernation.

### Draining a shared relay

A relay can stop creating forwarding entries. It can't inspect the streams
inside an existing session to distinguish an old visitor from a new one.
That makes the endpoints responsible for enforcing an existing-work-only
drain.

Connector sessions have no drain grace. For ingress, the relay stops
creating entries and notifies both endpoints to freeze admissions on
the affected session. If the endpoints can't confirm and enforce the
freeze, they must exclude the path.

Suppose visitors 1–96 are admitted. Visitor 97 has received a MySQL
greeting when R7 starts draining. The greeting commits the backend,
but visitor 97 is still `Negotiating`. Its setup traffic can't use R7
during drain grace.

| Available paths | What the endpoints do |
| --- | --- |
| R11 is usable | Exclude R7 in both directions before resuming admission. Continue visitor 97 on the same stream and backend over R11. |
| Only R7 remains | Only eligible admitted visitors can use R7 until its cutoff. Keep visitor 97's stream, backend and reservation while repairing another path within the original setup deadline. |
| Repair misses the deadline | Close visitor 97 and release its reservation after cleanup. Never replay the greeting on a different backend. |

The same restriction applies if QUIC could combine negotiation bytes
with admitted traffic in a single packet. If the endpoints can't keep
that traffic off R7, exclude R7. Lost notifications buy no time. A
known denial still stops affected work immediately.

Infrastructure initiates shutdown. On `SIGTERM`, a native process
drains ingress before closing co-located relay connections. On AWS,
the 75-second drain fits within the 120-second stop timeout.

### Certificates and private keys

The process that serves a name needs its private key. Control can
authorize names and coordinate issuance without holding every key.

| Identity | Where the key lives |
| --- | --- |
| Control certificate | Encrypted persistent storage accessible to control replicas |
| Visitor CA | A separate encrypted issuer seed at control |
| ACME account | A separate control key for orders at the public CA |
| Client certificate | The device or workload that proved possession |
| Service certificate | The publisher's protected certificate store |
| Relay certificate (native wildcard) | Protected storage shared only within the authorized relay scope |
| Relay certificate (Cloudflare edge) | Cloudflare's managed certificate for the Worker Custom Domain |

A native relay generates its key and sends a certificate signing request
(CSR) to control. A wildcard such as `*.a7.tnl-aws.dev` covers
`83fa.a7.tnl-aws.dev`, not the parent or a name under `b4`. Issuance
requires explicit authority for the wildcard and its DNS challenge.

Standalone processes use protected directories. Split deployments can
use protected files or S3-compatible storage with conditional writes.
On AWS, IAM limits access to the appropriate storage scope. A new
replica can load the current pair without placing another order.
Possession of a shared wildcard key alone can't identify the active
relay run. Relay clients also check the process key, lease and
registrations.

### Issuing once, installing per run

Suppose `api.example.com` and `dashboard.example.com` use the same
wildcard. Inside a publisher process, runs with the same certificate
plan and authorized storage scope share one certificate manager.
Stopping `api` doesn't cancel a renewal still needed by `dashboard`.

```text
  Publisher store              Control order
  save key and CSR ──────────> Pending
                                  ├── Failed: reason and retry guidance
                                  |
  verify key and chain <────── Issued
          |
          ├── api         Staged ───> Confirming ───> Installed (rev 8)
          └── dashboard   Staged ───> Confirming ───> Installed (rev 8)
```

The publisher saves the private key and pending CSR before submission.
Control verifies the CSR and identifies the order by the authorized
publisher or immutable assignment, domain, exact plan, ACME account
and CSR digest. The plan fixes the names and challenge method. The
order also records the originating service and run for attribution.

After a lost reply or restart, the same CSR and current permission can
recover the order. The publisher retains the plan information it needs
independently of order retention. A hostname alone can't recover someone
else's order. Conditional storage updates prevent a late writer from
overwriting a newer certificate.

Order status is read-only. `Pending` includes the next allowed retry;
`Failed` distinguishes temporary failure from permanent rejection.
An `Issued` order makes a chain available. It doesn't make a run ready.

Each run installs its certificate independently:

1. **Staged.** The publisher has verified scope, trust, chain, validity,
   names and the matching local key. It has loaded the pair for the run.
2. **Confirming.** The run presents its run token. Control checks either
   a managed issuance reference and revision, or a supplied public chain
   and expected predecessor. It rejects older or retired replacements
   and returns the effective expiry. A lost reply can be reconciled for
   that exact certificate without placing another order.
3. **Installed.** Control accepted the certificate and this run activated
   the same pair locally. Only an installed, still-valid certificate
   can serve new handshakes. Admission also checks the run's readiness.

Renewal repeats issuance and installation while the current certificate
remains in use. If the replacement fails, the old pair can continue
only until its own expiry or earlier invalidation.

A cached managed certificate can be confirmed with initial readiness.
Cold issuance, supplied chains and later rotation use the run-specific
installation operation. Ten compatible runs can therefore restart with
one manager, no new orders, ten independent installation checks and
no separate installation requests.

The CLI handles issuance and renewal during `tnl publish`. It reports
provisioning, warns after a two-minute stall and distinguishes a
retryable delay from a configuration error. `tnl domain status` shows
expiry and what still prevents release. Text, JSON and NDJSON expose
the same underlying state.

### Certificate and DNS workers

Control owns ACME challenges, finalization and DNS cleanup. Each order
records its next due time. Workers in one process share a queue. A
commit that brings work forward wakes the local workers; a bounded
recheck covers other replicas, missed wakeups and abandoned claims.

```text
  Due ───── lease and revision check ─────> Claimed
   ^                                           |
   |                             provider call outside transaction
   |                                           |
   └──── schedule next step <──── save progress and release claim
```

The claim, worker generation, revision and outstanding work live on
the order. If one authorization out of ten changes, control updates
two rows: that authorization and the order. The work index follows
outstanding obligations. Even a failed or canceled order may need
DNS cleanup or a check on whether the CA issued a certificate.

Control replicas load, decrypt and validate their own TLS material
at startup, when missing or when the installed revision changes.
Advancing an order doesn't reload a serving certificate.

DNS workers check endpoints, authorities and wildcards once each per
pass. At five seconds per pass, three empty claims amount to 51,840
statements per day per replica. A healthy parent checked every 40
seconds gets about 2,160 checks per day across the fleet, with a
two-minute freshness limit. The claim and fresh result change state;
an identical provider zone doesn't need another write.

Exact-name and wildcard operations on a shared DNS name have one owner
across replicas. The worker acquires ownership, reads the current
context and pins the provider zone before the first external write.
It records the cache bound before contacting the provider.

The intended change and a pending provider receipt can refer to different
writes. Keeping both lets a new worker recover after ownership loss,
verify uncertain effects and remove only values tnl created. Confirming
a receipt again preserves the original `ready_at`.

## Performance and resource limits

One session might carry 10,000 quiet connections. Another might carry
one upload at line rate. Visitor count describes application load
poorly and relay load even worse. Each layer accounts for the resource
it actually controls.

### Admission and stream credit

```text
  Initiator slot    reserve ── setup ── active ── cleanup ── release
  Publisher slot            reserve ─── active ── cleanup ── release
  QUIC stream               open ────── finished ────┐
                                  release credit ────┴───── reusable
```

Each endpoint reserves its own resources through cleanup. Ingress
enforces concurrent connections, rates, bursts, pending work and source
limits across path changes. A lifetime byte counter on one ingress
wouldn't enforce a global allowance: three processes could each spend
the same nominal 1 GB.

The initiator uses `OpenStreamSync` within the setup deadline. The
publisher accepts streams on that session and identifies operations by
QUIC connection and stream ID. Incoming unidirectional streams are
disabled at both ends and incoming bidirectional streams at the initiator.
In quic-go, `-1` disables them; zero selects the defaults.

`RequireStreamCreditRelease` ties incoming credit to both stream
completion and explicit release. If 16 operations finish copying but
four still have cleanup pending, 12 credits can return. The other
four return as their cleanup finishes. Rejected, reset and incomplete
streams follow the same rule.

This is why completion messages use stream 0. A session at its stream
limit must still be able to finish work. QUIC credit doesn't
reserve a target slot or replace the endpoint `CAPACITY` exchange.

### Flow control and scheduling

The receive window limits how much data can be in flight. With 16
streams, 64 KiB per stream in each direction and immediate replenishment,
the simplified aggregate duplex ceiling is:

```text
  2 × 16 × 65,536 bytes / RTT

  RTT 20 ms   ≈ 104.9 MB/s
  RTT 50 ms   ≈  41.9 MB/s
```

These are calculations, not measurements. Increasing every window up
front has a cost: advertised credit is a promise the receiver can't
retract. tnl accounts for initial credit and lets stream and connection
windows grow within the available budget. The nonblocking
`AllowConnectionWindowIncrease` callback makes that decision without
calling back into the connection.

| Where work accumulates | How tnl bounds it |
| --- | --- |
| Before authentication | Separate rate, time, memory and byte limits for provisional work. |
| Session and relay connection | Account for sockets, state, timers, flow-control credit, borrowed buffers, queued and unacknowledged bytes, and cleanup. |
| Writer | Schedule ready forwarding entries fairly by bytes. A blocked writer leaves the ready queue until it can progress. |
| Control and recovery | Reserve room for renewal, completion and repair, even when a bulk reader stops. Urgent messages can't overtake bytes already submitted. |
| Under pressure | Reject new work before commitment, apply backpressure to streams and account for excess datagram drops. Preserve acknowledged data and pacing. |
| Shutdown | Invalidate, detach and cancel, then wait for outstanding users before returning resources once. Keep replay evidence for its required lifetime. |

With 10,000 forwarding entries, allocating 256 queue slots to each
would require 2,560,000 slots. Instead queues grow on demand. If three
entries are ready, the writer considers three. Expiry scheduling is
shared. Losing a relay connection invalidates it once and spreads path
repairs over time rather than launching 10,000 simultaneous dials.

An alternative path needs enough capacity to forward. Its existence
doesn't guarantee the throughput of the preferred path. Queue age,
processing time, writer stalls and simultaneous path switches determine
how much headroom a relay needs.

### What reaches control

Consider 1,000 connector sessions with 100 application streams and two
relays each. At one full permission renewal per minute:

```text
  100,000 streams
       |
       +-- 1,000 sessions ────────────> 1,000 decisions/min at control
       |                                1,000 updates/min on stream 0
       |
       +-- 2,000 forwarding entries ──> 2,000 forwarding updates/min at relays
```

Doubling the streams leaves those renewal counts unchanged. Adding a
relay to every session adds 1,000 forwarding updates per minute but no
permission decisions at control. Native visitors and active HTTP
credentials have their own schedules.

| Population | Nominal work before latency and retries |
| --- | --- |
| 100,000 service runs | About 1,667 read-only checks and signatures per second at one per minute. |
| One unchanged managed publisher | Active runs carry assignment revisions. With no runs, one shared check covers all environments. Compute verification is independent. |
| 10,000 visible runs, 100 used by ingress | 100 session permissions on demand. Visitor decisions depend on the people actually connecting. |
| 1,000 infrastructure processes | 100 conditional lease updates per second at ten-second intervals. |

These estimates describe different workloads. A capacity calculation
also needs request bytes, signature verification, rows visited, locks,
triggers, index maintenance, retries, retention and eventual deletion.

### PostgreSQL work per operation

The following budgets count logical row changes through commit,
including triggers and deferred work, with service audit disabled.

| Operation | Ordinary work | Row changes |
| --- | --- | ---: |
| HTTP request with cached permission | Local request checks | 0 |
| Another application stream | Endpoint admission; visitor lookup counted separately | 0 |
| Run or session permission renewal | One current access decision per service run or session | 0 |
| HTTP visitor permission (browser session, share session, share token or client certificate) | One lookup on a miss or active renewal, per credential, service and host | 0 |
| Native visitor admission or renewal | One decision from the publisher per visitor | 0 |
| Path switch or repair with current discovery | Local checks, no control call | 0 |
| Reuse a client certificate with identical binding | Recheck authority, key and validity | 0 |
| Change only the client certificate's device session binding | Update that binding once | 1 |
| Workload lease extension | Advance proof sequence and deadline together | 1 |
| Infrastructure lease renewal | Update the exact process and lease revision | 1 |

Read-only permission checks run under PostgreSQL `READ ONLY`, including
authentication, signing, retries and denial. They take no row locks,
increment no sequences and defer no writes to another connection.
Issuer initialization, key retention and rotation have their own
lifetimes.

Creation, retirement, readiness changes, publisher registration reports,
cleanup contests, recovery observations and enabled audit are separate
operations.
For example, a MySQL greeting can complete a recovery episode during
an otherwise read-only authorization.

For leases, an index on every moving deadline can force an index
update on every renewal. Stable identity indexes allow PostgreSQL
heap-only updates where the page has room and the expiry queries
permit it. One logical update doesn't necessarily mean one physical
write.

### Workload renewal

A workload may have access to ten services. Extending the workload
session changes one fact shared by all ten. The proof sequence and
lease deadline advance in the same row.

```text
  Workload                    Control                     PostgreSQL
     |--- session S, proof 8 ---->|                            |
     |                            |--- advance S from 7 to 8 ->|
     |                            |<-- committed --------------|
     |<-- confirmation 8 ---x     |                            |
     |--- retry proof 8 --------->|                            |
     |                            |--- check S and rights ---->|
     |                            |<-- still at 8 -------------|
     |<-- confirmation 8 ---------|                            |
```

`WorkloadLeaseConfirmation` carries the workload session ID, renewal
sequence, lease expiry, next renewal time and rights revision. If access
narrowed, it includes the changed rights and deadlines. The retry can
learn about a change without extending the lease a second time.

Early proofs don't buy time. An old, skipped or mismatched proof
fails. The client checks the workload session and sequence before
applying a reply. Extending the workload lease doesn't extend any
transport session. Each needs its own signed permission renewal.

At one extension every 30 seconds, 1,000 workloads cause 2.88 million
logical updates per day, before index maintenance and vacuum. The
number of authorized services doesn't multiply that cost.

### Queries and changes

Control authenticates the caller once and checks access to the
requested scope. Alice can belong to 20 teams without loading all
20 memberships to connect to `db`. A signed service-actor assertion
that can be used only once is a separate case: consuming it costs a
replay-protection write.

Saved bindings resolve the exact service with current visitor
authority. URL, name, project and environment searches filter on the
server. If two authorized results match, the ambiguity remains visible.
`tnl status` reads scoped summaries and bindings without decrypting
the application configuration or launching compute.

For inventories, control authorizes a bounded page together in a
consistent snapshot. Statement count per page doesn't grow with the
number of items. Sparse results may still need multiple candidate
pages. Pagination checks access before lookahead and resumes from
the last returned item.

| Change | What control stores |
| --- | --- |
| Routing change | Advance the affected routing groups in the same commit. A publisher registration change needn't redistribute ingress routes. |
| Project configuration | Update changed declarations, bindings, policies and affected workload sessions. Losing a binding can narrow rights even if the workload definition didn't change. |
| Revocation | Record the actual transition, actor, result and time once. A delayed retry can't revoke a later grant. |
| Device login | Record approval, denial, issue, consumption or cancellation. A pending poll is a read and can reuse verified discovery. |
| Invitation | Keep the creation retry secret separate from delivery claims. Listing derives expiry. A retry cannot send a completed invitation again. |
| Integration compute | Verify actual process activity and record process expiry independently of assignment changes. One eligible process occupies one place per project across environments. |

Control checks mutations again at commit. It doesn't hold an authority
transaction across network I/O. Each recipient enforces expiry locally,
so a delayed cleanup job or missed notification can't keep access alive.

### Retention and cleanup

Independent maintenance queues share a scheduler. Each turn limits
both rows examined and rows changed. Only productive queues need
another immediate turn. Expiry queries, including client certificate
expiry, use indexes that match the work being claimed.

| State | When it can be released |
| --- | --- |
| Abandoned run or temporary service | After the exact cleanup decision, outstanding grants and applicable startup or fixed expiry limits. Temporary services retain the two-minute grace after the last run closes. |
| Company access | Reconcile the affected people, namespace grants and publishers on loss of authority, independently of audit. |
| Login or workload | After dependent proofs, child credentials, leases, retry and audit obligations end. |
| Guest trial | Remove hour-old issuance digests on the privacy schedule. Retain the evidence needed to resolve allocation retries. |
| Invitation delivery | Release expired claims and prune completed delivery state in batches, retaining the invitation history. |
| Historical port | Wait for quarantine, DNS clearance, certificates and uncertain issuance tied to the original revision. A later unrelated issuance can't keep the port reserved. |

Runtime readiness checks database reachability and compatibility in
one query. Startup and migration perform full validation.

During storage-key rotation, workers process claimable batches before
checking what remains. A locked row still counts. The old key stays
available until every surviving secret, including `service_ip_keys`,
has been covered.

## Observability

Suppose R7 disappears at noon. Alice's direct path keeps carrying
database replies. A minute later a new public visitor receives a
MySQL greeting.

```text
  Relay connectivity    R7 lost at 12:00
  Alice's SQL stream    No interruption observed
  Public recovery       First successful write at 12:01, if an episode opened
```

All three observations can be true. A relay disappearing, a stream
stalling and a visitor reaching the service are different events.

### HTTP path headers

The publisher captures one transport snapshot per HTTP request for
the SDK or HTTP target. Two requests on the same connection can see
different paths. Reading the snapshot never starts a probe or waits
for a measurement.

```text
  To publisher     Ingress ----- WSS ---- R7 ----- UDP ----> Publisher
  From publisher   Ingress <----------- direct UDP --------- Publisher
```

| Headers | Meaning in this example |
| --- | --- |
| `Tnl-Publisher-Rtt-Ms`, `Tnl-Publisher-Rtt-Observed-At` | The publisher's smoothed QUIC RTT to its peer on the outgoing direct path. The ACK may return through R7. Excludes the public socket and target connection. |
| `Tnl-To-Publisher-*`, `Tnl-From-Publisher-*` | Each sender's sampled path and observation time. Only the first direction has relay fields here. |
| Directional `Ingress-Relay-*` or `Connector-Relay-*`, and `Relay-Publisher-*` | Transport and any fresh RTT and timestamp for each physical leg. |

The endpoint measures a UDP leg using management QUIC on that socket.
For WSS it uses an existing round trip only when it measures the right
leg. Adding two leg RTTs wouldn't give the end-to-end QUIC RTT.

Without a current measurement the transport remains visible but the
RTT and timestamp are absent. For example, `Path.Stats()` can expose
an initial 100 ms estimate. Reading it doesn't make it a measurement.
The timestamp belongs to the sample, even if two samples happen to
have the same value.

Endpoints exchange optional observations in sequenced
[QUIC DATAGRAMs](https://www.rfc-editor.org/rfc/rfc9221.html) tied to
the observed path binding. The sender coalesces changes and can drop
stale or backlogged samples. A blocked diagnostic send can be canceled
independently. Renewal, completion, delivery proofs and the session's
own QUIC packets never use this channel.

The publisher strips reserved headers and trailers from both visitor
and application input. Targets receive diagnostics independently of
response visibility. Authorized, verified visitors see details by
default. `http.exposePath` can include allowed anonymous visitors.
Denials expose only trace correlation when available.

### Measuring public recovery

`tnl_control_service_recovery_duration_seconds` measures the time from
the start of a recovery episode to the first successful write of
publisher bytes to a public visitor.

An unexpected disconnect that loses a ready publisher registration
can open a durable **recovery episode** even when another path survives.
The **service recovery observation** ends at the time ingress actually
writes the publisher's bytes, not when control receives the report.

```text
  Control                       Ingress                         Visitor
      |--- route + episode E ----->|                                |
      |                            |--- publisher bytes ----------->|
      |                            | record first successful write t|
      |<-- E, run, visitor, t -----|                                |
      | persist and count once     |                                |
      |--- reply lost --------x    |                                |
      |<-- same E and t -----------| even after visitor close       |
```

Control checks the authenticated reporting process and its lease at
delivery, service, run ID and number, visitor, episode and time bounds.
A crossed, canceled or stale episode can't count. The first valid
commit wins across all ingress and control replicas. Only the committing
process records the Prometheus observation.

A server-first MySQL greeting can count before the visitor completes
certificate authorization. The metric describes public delivery, not
successful admission. It requires neither an audit event nor a durable
visitor row.

PostgreSQL updates the episode and cumulative histogram in one
transaction. That preserves count, sum and inclusive buckets through
restart and cleanup. Rebuilding the sum from the same episode values
can change it because floating-point addition depends on order:

```text
  0.1 + 0.2 + 0.3   →   0.6000000000000001
  0.3 + 0.2 + 0.1   →   0.6
```

The rows don't encode that update order. Scraping the metric reads
the stored result without scanning episode history.

### Fleet metrics

One collector checks whether a sample is due, then publishes the
complete result with its original observation time. Other replicas
read the committed sample and can take over on failure. A partial
pass can't advance freshness, erase a loss or announce recovery.
Only the committing collector reports transitions.

| Series | Interval | Interpretation |
| --- | --- | --- |
| `tnl_control_service_runs_connectivity`, `tnl_control_service_connectivity_*` | 30 s | Reported publisher registrations, unresolved losses and retirement. Read the latest complete snapshot; don't sum replicas. Omit stale gauges after 90 s. |
| Guest trials | 30 s | Each event has its own 24-hour window: issuance, first allocation, first readiness and the two end reasons. A trial issued yesterday can become ready today. |
| Port capacity | 30 s | Configured, held, quarantined and available ports per pool. |
| Hosted adoption, when enabled | 5 min | Distinct eligible subjects active today and in the last seven and 30 UTC days. The dashboard requires a complete same-day sample within 12 minutes. |

Three ready relays provide redundancy. One can be the expected idle
state. Zero doesn't prove an interruption in a session using direct
UDP. Missing data is different from a measured zero.

Likewise, the creation date of a run doesn't establish activity.
A run first ready 40 days ago can be active today, and an unclosed
run can belong to a crashed publisher. Adoption needs evidence of
activity within the measured window.

For 100,000 runs, four replicas scanning every 30 seconds would visit
1.152 billion rows per day. One shared scan visits 288 million. These
are calculated row visits, excluding sample storage, retries and
cleanup.

### Audit and HTTP inspection

An authorized `GET /checkout` returns `500`. A team manager wants
to know whose access tnl allowed. The publisher operator wants to
know whether tnl or the app returned the error.

| | Service audit | Local HTTP inspection |
| --- | --- | --- |
| Default | Off per service | `none` on every publishing path |
| Contents | Subject, scope, decision and relevant source digest. No URL path. | Method, path, status, origin, outcome and duration. No actor or grant ID. |
| Storage | Control PostgreSQL, 30 days | Publisher SQLite, 24 hours and 64 MiB by default |
| Reader | Team manager | Local operator with `--inspection-mode summary` |
| 1,000 allowed requests on one connection in one access context, all retained | Open + first success + close = **3 events** | **1,000 summaries** |

```sh
tnl audit list --service shop --since 24h --output json
tnl inspect list
tnl inspect show <id>
```

The publisher checks all 1,000 requests regardless of either setting.
With both off, it skips audit-only identifiers, digests, events,
queues, inspection wrappers and log writes. Delivery evidence, access
checks, replay protection and operational metrics remain independent.

**Service audit** records the first successful `http.decision` for
each distinct subject, scope and relevant verified source on that
connection. Concurrent HTTP/2 successes count once. Renewal or a path
switch alone creates no new context. Each denial is a separate event.

Control verifies the reporter, scope, time bounds and signed evidence,
including when an open arrives after the close. Ingress visitors are
identified by their own permissions. A pre-login denial has no
authenticated visitor identity. No credentials, raw IP addresses,
SQL or bodies go into the log.

Delivery is bounded and best effort. Control deduplicates retries,
but a crash can lose queued observations. Access enforcement never
waits for logging.

Opening, completion, certificate issuance, per-run installation and
management changes have their own events. Device enrollment and
revocation each belong to one identity and device, even on a team
with 500 services. Workload audit covers creation, revocation and
certificate issuance. Ordinary renewal adds no audit row.

**Local inspection** records request summaries, including interrupted
responses. It excludes reserved paths, query strings, headers and
bodies. The recorder batches inserts and pruning within its queue and
per-service limits. A slow recorder can't hold up forwarding. The CLI
supports numbered records, filtering and JSON.

**Telemetry** follows its own saved preference at collection,
persistence and send. Turning it off and back on invalidates previously
queued events and counts even if a collector missed the disabled
interval. Only an in-flight delivery needs rapid cross-process
cancellation checks.

### What counts as delivery

Suppose the publisher sends 128 bytes of a database response through
R7, then retransmits that range over direct UDP. Both paths did work.
The application received those bytes once.

```text
  Application    128 bytes of the reply                 128 useful bytes
                       /         \
  QUIC          packet on R7     new packet on direct   same stream range
                     |                    |
  Physical      two relay legs        one UDP send       separate wire costs
```

Verifying a transfer takes three kinds of evidence:

| Layer | What it establishes |
| --- | --- |
| Application | Unique verified byte ranges, full content digests, request count, final reply, half-close and EOF |
| QUIC | Connection, path ID, packet numbers, stream ranges and the actual ACK return path |
| Physical | Path binding and revision, forwarding entry where applicable, direction, sender submission, relay receipt and forwarding, authenticated receiver acceptance |

Signed delivery results describe each direction separately. Only the
intersection of submitted and authenticated receiver bytes counts
toward a path's coverage. On UDP-only relay paths the relay's payload
count also bounds that coverage. Setup, ACK-only traffic, retransmission,
padding, wrappers, drops, failed writes and partial submissions are
accounted for separately.

Useful throughput counts verified application bytes once. Aggregate
duplex throughput is upload plus download over the same elapsed time.
The design has two independent targets: match unmodified direct QUIC
under the same workload and reach **162.5 decimal MB/s (1,300 Mbit/s)**.
Both apply to connector and ingress on direct UDP and each of the four
UDP/WSS relay combinations. The 1,280-byte IP MTU case carries whole
datagrams. Bytes that fall back to WSS count as WSS.

These are targets, not measured rates. The correctness condition is the
same at any speed: Alice gets the original reply on the original database
session, or a failure that leaves the outcome unknown. A second execution
can never count as recovery.

---

## Draft references

The [previous design](tnl-transport-design.md) contains the decision
record, [review questions](tnl-transport-design.md#review-gates),
[acceptance cases](tnl-transport-design.md#acceptance-scenarios) and
[feasibility checks](tnl-transport-design.md#feasibility-checks).
That document calls a tnl session a *peer*.

The message names, Go signatures and proposed packet layouts illustrate
the contracts. Changes to protected protocols require a separate proposal
and independent protocol and cryptographic review before adoption.

| Section | Supporting material |
| --- | --- |
| [Connections](#connections) | [Application API](tnl-transport-design.md#application-api) · [State machines](tnl-transport-design.md#strongly-typed-state-machines) · [Failure cases](tnl-transport-design.md#decisions-during-failure) |
| [Establishing a connection](#establishing-a-connection) | [Discovery](tnl-transport-design.md#discovery-updates) · [Startup](tnl-transport-design.md#cold-start) · [Service runs](tnl-transport-design.md#publisher-run-creation) · [Confirmation](tnl-transport-design.md#confirming-the-peer) |
| [Moving packets](#moving-packets) | [Relay protocol](tnl-transport-design.md#relay-protocol) · [UDP](tnl-transport-design.md#protected-udp) · [WebSockets](tnl-transport-design.md#websocket-messages) · [I/O and revocation](tnl-transport-design.md#where-a-decision-takes-effect) |
| [Multipath](#multipath) | [Path binding](tnl-transport-design.md#from-a-registration-to-a-quic-path) · [Direct UDP](tnl-transport-design.md#direct-udp) · [Consent](tnl-transport-design.md#consent-timing) · [Repair](tnl-transport-design.md#one-repair-flow-for-connector-and-ingress) |
| [Access control](#access-control) | [Connector](tnl-transport-design.md#connector-authorization) · [Ingress](tnl-transport-design.md#ingress-visitors) · [Renewal](tnl-transport-design.md#read-only-peer-renewal) · [Successor matching](tnl-transport-design.md#where-a-permission-takes-effect) |
| [Lifetimes](#connection-and-publisher-lifetimes) | [Completion](tnl-transport-design.md#connector-completion) · [Ingress EOF](tnl-transport-design.md#completing-a-visitor-on-peer-control) · [Handoff](tnl-transport-design.md#publisher-handoff) · [Cleanup](tnl-transport-design.md#publisher-loss-and-cleanup) |
| [Infrastructure](#infrastructure) | [Enrollment](tnl-transport-design.md#process-enrollment) · [Leases](tnl-transport-design.md#infrastructure-leases) · [Cloudflare](tnl-transport-design.md#cloudflare-wss-relays) · [Issuance](tnl-transport-design.md#publisher-certificate-issuance) · [DNS](tnl-transport-design.md#certificate-and-dns-work) |
| [Performance](#performance-and-resource-limits) | [Resource management](tnl-transport-design.md#resource-management) · [Write budgets](tnl-transport-design.md#postgresql-write-budgets) · [Control operations](tnl-transport-design.md#one-decision-per-operation) · [Qualification method](tnl-transport-design.md#qualification-method) |
| [Observability](#observability) | [Headers](tnl-transport-design.md#sdk-path-headers-and-rtt) · [Recovery](tnl-transport-design.md#measuring-recovery) · [Audit](tnl-transport-design.md#audit-write-counts) · [Inspection](tnl-transport-design.md#local-http-inspection) · [Delivery evidence](tnl-transport-design.md#evidence-at-three-levels) |
| Background | [Original investigation](tnl-transport-rewrite.md) · [Performance evidence](tnl-transport-design.md#throughput-targets-and-starting-point) · [Source revisions](tnl-transport-design.md#evidence-and-integration-inputs) · [Implementation and migration](tnl-transport-design.md#delivery-plan) |
