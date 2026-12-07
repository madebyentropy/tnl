// use the incoming connection's own transport estimate, not a timed publisher
// fetch: that fetch also includes ingress, relay, and publisher work.
export function clientRTT(request: Request): number | null {
  const cf: unknown = "cf" in request ? request.cf : undefined;
  if (typeof cf !== "object" || cf === null || !("httpProtocol" in cf)) return null;
  let value: unknown;
  if (cf.httpProtocol === "HTTP/3") {
    value = "clientQuicRtt" in cf ? cf.clientQuicRtt : undefined;
  } else if (
    cf.httpProtocol === "HTTP/1.0" ||
    cf.httpProtocol === "HTTP/1.1" ||
    cf.httpProtocol === "HTTP/2"
  ) {
    value = "clientTcpRtt" in cf ? cf.clientTcpRtt : undefined;
  }
  return typeof value === "number" && Number.isFinite(value) && value > 0 && value <= 60_000
    ? value
    : null;
}
