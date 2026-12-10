import type { PortableFixture } from "../../packages/ts/test/portable-integration/fixture.ts";

export function chromeArguments(fixture: PortableFixture): string[] {
  const control = new URL(fixture.control_url);
  return [
    `--ignore-certificate-errors-spki-list=${fixture.spki_pins.join(",")}`,
    `--host-resolver-rules=MAP ${control.hostname}:${control.port || "443"} ${fixture.control_dial_address}, ${fixture.relays.map((relay) => `MAP ${relay.address} ${relay.dial_address}`).join(", ")}, MAP localhost 127.0.0.1`,
  ];
}

export function workerdConfiguration(fixture: PortableFixture, wasm: string): string {
  const tls = (root: string) =>
    `(trustBrowserCas = false, trustedCertificates = [${JSON.stringify(root)}])`;
  const external = (name: string, address: string, hostname: string, root: string) =>
    `(name = ${JSON.stringify(name)}, external = (
      address = ${JSON.stringify(address)},
      https = (certificateHost = ${JSON.stringify(hostname)}, tlsOptions = ${tls(root)})
    ))`;
  const relays = fixture.relays.map((relay, index) =>
    external(`relay${index}`, relay.dial_address, relay.tls_server_name, fixture.relay_root_pem),
  );
  return `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "main", worker = (
      modules = [
        (name = "worker.mjs", esModule = embed "worker.mjs"),
        (name = "connector.wasm", wasm = embed ${JSON.stringify(wasm)})
      ],
      compatibilityDate = "2026-10-31",
      bindings = [
        (name = "CONTROL", service = "control"),
        ${fixture.relays.map((_, index) => `(name = "RELAY${index}", service = "relay${index}")`).join(",\n        ")},
        (name = "POST_QUANTUM", service = "post-quantum")
      ],
      globalOutbound = "local"
    )),
    ${external("control", fixture.control_dial_address, new URL(fixture.control_url).hostname, fixture.control_root_pem)},
    ${relays.join(",\n    ")},
    ${external("post-quantum", fixture.post_quantum_probe.address, "localhost", fixture.relay_root_pem)},
    (name = "local", network = (
      allow = ["127.0.0.0/8", "::1/128"],
      tlsOptions = ${tls(fixture.relay_root_pem)}
    ))
  ],
  sockets = [(name = "http", address = "127.0.0.1:0", http = (), service = "main")]
);
`;
}
