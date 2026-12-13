import { navigationPath, pathDiagram } from "../path-display.ts";
import { createSignal, onCleanup, onMount } from "solid-js";

const unknownPath = pathDiagram();

export default function PathView() {
  const [path, setPath] = createSignal(unknownPath);
  let timer: ReturnType<typeof setInterval> | undefined;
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
    timer = setInterval(read, 1_000);
  });
  onCleanup(() => {
    window.removeEventListener("load", read);
    clearInterval(timer);
  });
  return (
    <pre class="network-path" aria-label="network path">
      {path()}
    </pre>
  );
}
