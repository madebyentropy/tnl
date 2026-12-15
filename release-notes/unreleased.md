# unreleased

## Breaking change: upgrade tunnel peers together

The project owner approved replacing both tunnel transports in one cutover
so connector and ingress traffic can use the same relay packet engine.
Old and new tunnel peers cannot exchange application traffic. The new
handshake rejects incompatible versions. WSS remains available when UDP
is blocked. Visitor TLS and the control API keep their existing contracts.

1. Stage matching `tnld`, `tnl`, SDK packages and embedded runtimes. Keep the
   previous builds for rollback.
2. In one maintenance window, stop new admissions and drain to a deadline.
   Connections still open at the deadline can end.
3. Replace control, ingress and relays together, or update standalone. Update
   publishers, connectors, installed jobs and cached browser bundles.
4. Verify publication, connector access and public endpoint access. Check
   direct UDP, relay UDP, WSS fallback and relay recovery before reopening.

To roll back, drain again and restore the previous server **and** client
versions together. This transport change needs no database reset, credential
rotation or replacement of publisher identities or client state.

Release preparation, compatibility changes, and upgrade steps are recorded in
[0.2.0-rc.11](v0.2.0-rc.11.md).
