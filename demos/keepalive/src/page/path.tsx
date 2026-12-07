import { navigationPath } from "../path-display.ts";
import { createSignal, onCleanup, onMount } from "solid-js";

const unknownPath =
  "you\n | https\n v\nedge (unknown)\n | https\n v\ningress (unknown)\n | unknown\n v\nrelay (unknown)\n | unknown\n v\nhosting browser (unknown)";

export default function PathView() {
  const [path, setPath] = createSignal(unknownPath);
  const read = () => {
    const navigation = performance.getEntriesByType("navigation")[0];
    setPath(
      navigationPath(
        typeof PerformanceNavigationTiming !== "undefined" &&
          navigation instanceof PerformanceNavigationTiming
          ? (navigation.serverTiming ?? [])
          : [],
      ) ?? unknownPath,
    );
  };
  onMount(() => {
    read();
    window.addEventListener("load", read, { once: true });
  });
  onCleanup(() => window.removeEventListener("load", read));
  return (
    <pre class="network-path" aria-label="network path">
      {path()}
    </pre>
  );
}
