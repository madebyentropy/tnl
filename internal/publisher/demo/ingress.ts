import { ingress } from "../../../packages/ts/src/internal/ingress.ts";
import * as z from "zod";
import { showPath } from "./path.ts";

const stateSchema = z.object({
  control_url: z.string(),
  network_path: z.object({
    ingress_id: z.string().min(1).max(256),
    ingress_run_id: z.string().regex(/^ir_[A-Za-z0-9]{22}$/),
  }),
});
const freshnessMs = 15_000;
type State = z.infer<typeof stateSchema>;
let state: State | undefined;
let sample: Awaited<ReturnType<typeof ingress>> | undefined;
let active: { state: State; lifetime: AbortController } | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;
let stopped = false;
let retryAt = 0;
let pathState: unknown;
let pathTimer: ReturnType<typeof setTimeout> | undefined;

function renderPath() {
  clearTimeout(pathTimer);
  showPath(pathState);
  // expire the last response's facts without another state request or ping.
  if (!stopped && !document.hidden) pathTimer = setTimeout(renderPath, 1_000);
}

function samePath(left: State | undefined, right: State | undefined) {
  return (
    left?.control_url === right?.control_url &&
    left?.network_path.ingress_id === right?.network_path.ingress_id &&
    left?.network_path.ingress_run_id === right?.network_path.ingress_run_id
  );
}

function render() {
  const node = document.getElementById("browser-ingress");
  const observed = sample;
  const age = Date.now() - Date.parse(observed?.measuredAt ?? "");
  const matches =
    state !== undefined &&
    observed !== undefined &&
    observed.ingressId === state.network_path.ingress_id &&
    observed.ingressRunId === state.network_path.ingress_run_id &&
    age >= -5_000 &&
    age < freshnessMs;
  if (node !== null)
    node.textContent = `https · RTT ${matches ? observed.rttMs.toFixed(1) : "--"} ms`;
  return matches ? freshnessMs - age : 0;
}

function refresh() {
  clearTimeout(timer);
  const remaining = render();
  if (state === undefined || stopped || document.hidden) return;
  if (active !== undefined) {
    if (!samePath(active.state, state)) active.lifetime.abort();
    return;
  }
  const delay = Math.max(remaining, retryAt - Date.now());
  if (delay > 0) {
    timer = setTimeout(refresh, delay);
    return;
  }
  const operation = { state, lifetime: new AbortController() };
  active = operation;
  void ingress({ controlUrl: operation.state.control_url, signal: operation.lifetime.signal })
    .then((value) => {
      if (!operation.lifetime.signal.aborted && samePath(state, operation.state)) sample = value;
    })
    .catch(() => {
      sample = undefined;
    })
    .finally(() => {
      active = undefined;
      // failed or mismatched probes retry at a bounded rate. an interrupted
      // probe must finish closing before a restored page starts its replacement.
      retryAt = operation.lifetime.signal.aborted ? 0 : Date.now() + freshnessMs;
      if (render() > 0) retryAt = 0;
      refresh();
    });
}

function pause() {
  active?.lifetime.abort();
  clearTimeout(timer);
  clearTimeout(pathTimer);
  render();
}

function resume() {
  retryAt = 0;
  renderPath();
  refresh();
}

window.addEventListener("tnl-demo-path", (event) => {
  const detail: unknown = event instanceof CustomEvent ? event.detail : undefined;
  pathState = detail;
  renderPath();
  const parsed = stateSchema.safeParse(detail);
  const next = parsed.success ? parsed.data : undefined;
  if (!samePath(state, next)) {
    sample = undefined;
    retryAt = 0;
    active?.lifetime.abort();
  }
  state = next;
  refresh();
});
window.addEventListener("pagehide", () => {
  stopped = true;
  pause();
});
window.addEventListener("pageshow", () => {
  stopped = false;
  resume();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) pause();
  else resume();
});
