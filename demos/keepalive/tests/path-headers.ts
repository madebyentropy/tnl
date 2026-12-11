export function pathHeaders(
  run: string,
  access: "public" | "connector" = "public",
  at = new Date(Date.now() - 1_000).toISOString(),
): Record<string, string> {
  return {
    "Tnl-Access-Path": access,
    "Tnl-Service-Run-Id": run,
    "Tnl-Visitor-Connection-Id": `vc_${"b".repeat(22)}`,
    "Tnl-Ingress-Region": "aws:us-east-1",
    "Tnl-To-Publisher-Delivery": "relay",
    "Tnl-To-Publisher-Delivery-Observed-At": at,
    "Tnl-To-Publisher-Relay-Region": "aws:us-west-1",
    "Tnl-To-Publisher-Ingress-Relay-Transport": "quic",
    "Tnl-To-Publisher-Connector-Relay-Transport": "wss",
    "Tnl-To-Publisher-Relay-Publisher-Transport": "wss",
    "Tnl-To-Publisher-Relay-Publisher-Rtt-Ms": "4.5",
    "Tnl-To-Publisher-Relay-Publisher-Rtt-Observed-At": at,
    "Tnl-To-Publisher-Publisher-Connection-Id": "connection-to",
    "Tnl-To-Publisher-Publisher-Connection-Slot": "0",
    "Tnl-To-Publisher-Publisher-Connection-Assignment-Revision": "17",
    "Tnl-From-Publisher-Delivery": "direct",
    "Tnl-From-Publisher-Delivery-Observed-At": at,
    "Tnl-Publisher-Rtt-Ms": "12.25",
    "Tnl-Publisher-Rtt-Observed-At": at,
  };
}
