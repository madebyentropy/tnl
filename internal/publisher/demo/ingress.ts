import { ingress } from "../../../packages/ts/src/internal/ingress.ts";
import * as z from "zod";

const stateSchema = z.object({
  control_url: z.string(),
  network_path: z.object({
    ingress_id: z.string().min(1).max(256),
    ingress_run_id: z.string().regex(/^ir_[A-Za-z0-9]{22}$/),
  }),
});
const freshnessMs = 15_000;
let state: z.infer<typeof stateSchema> | undefined;
let sample: Awaited<ReturnType<typeof ingress>> | undefined;
let active: { control: string; lifetime: AbortController } | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;
let stopped = false;

function render() {
  clearTimeout(timer);
  const node = document.getElementById("browser-ingress");
  if (node === null) return;
  const observed = sample;
  const age = Date.now() - Date.parse(observed?.measuredAt ?? "");
  const matches =
    state !== undefined &&
    observed !== undefined &&
    observed.ingressId === state.network_path.ingress_id &&
    observed.ingressRunId === state.network_path.ingress_run_id &&
    age >= -5_000 &&
    age < freshnessMs;
  node.textContent = `https · RTT ${matches ? observed.rttMs.toFixed(1) : "--"} ms`;
  if (matches && !stopped) timer = setTimeout(render, freshnessMs - age);
}

function refresh() {
  render();
  if (state === undefined || stopped) return;
  if (active !== undefined) {
    if (active.control !== state.control_url) active.lifetime.abort();
    return;
  }
  if (sample !== undefined && Date.parse(sample.measuredAt) > Date.now() - freshnessMs) return;
  const operation = { control: state.control_url, lifetime: new AbortController() };
  active = operation;
  void ingress({ controlUrl: operation.control, signal: operation.lifetime.signal })
    .then((value) => {
      if (!operation.lifetime.signal.aborted && state?.control_url === operation.control)
        sample = value;
    })
    .catch(() => {
      sample = undefined;
    })
    .finally(() => {
      active = undefined;
      render();
      if (!stopped && state !== undefined && state.control_url !== operation.control) refresh();
    });
}

window.addEventListener("tnl-demo-path", (event) => {
  const parsed = stateSchema.safeParse(
    event instanceof CustomEvent ? (event.detail as unknown) : undefined,
  );
  const next = parsed.success ? parsed.data : undefined;
  if (state?.control_url !== next?.control_url) {
    sample = undefined;
    active?.lifetime.abort();
  }
  state = next;
  refresh();
});
window.addEventListener("pagehide", () => {
  stopped = true;
  active?.lifetime.abort();
  clearTimeout(timer);
});
window.addEventListener("pageshow", () => {
  stopped = false;
  refresh();
});
