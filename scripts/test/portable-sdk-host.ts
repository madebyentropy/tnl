import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";
import * as z from "zod";

// each caller retains its HTTP protocol, TLS policy, observations, and restart loop.
export async function startPortableWorker(
  root: string,
  configuration: string,
  signal: AbortSignal,
  redact: (message: string) => string,
) {
  signal.throwIfAborted();
  const require = createRequire(import.meta.url);
  const binary = z.object({ default: z.string().min(1) }).parse(require("workerd")).default;
  const child = spawn(binary, ["serve", configuration, "--control-fd=3"], {
    cwd: root,
    stdio: ["ignore", "pipe", "pipe", "pipe"],
  });
  let diagnostics = "";
  child.stderr?.on("data", (bytes: Buffer) => {
    diagnostics = (diagnostics + bytes.toString()).slice(-16_384);
  });
  child.stdout?.resume();
  const ended = new Promise<void>((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, reason) => {
      if (code === 0 || reason === "SIGTERM" || reason === "SIGKILL") resolve();
      else reject(new Error(`workerd exited with ${code}: ${redact(diagnostics)}`));
    });
  });
  void ended.catch(() => {});
  const control = child.stdio[3];
  let lines: ReturnType<typeof createInterface> | undefined;
  let closing: Promise<void> | undefined;
  const close = (crash = false): Promise<void> =>
    (closing ??= (async () => {
      lines?.close();
      signal.removeEventListener("abort", interrupted);
      child.kill(crash ? "SIGKILL" : "SIGTERM");
      const force = setTimeout(() => child.kill("SIGKILL"), 5_000);
      try {
        await ended;
      } finally {
        clearTimeout(force);
      }
    })());
  const interrupted = () => {
    void close().catch(() => {});
  };
  signal.addEventListener("abort", interrupted, { once: true });
  try {
    if (control === null || control === undefined || !("read" in control))
      throw new Error("workerd control pipe is missing");
    const reader = createInterface({ input: control });
    lines = reader;
    const listen = z.object({
      event: z.literal("listen"),
      socket: z.literal("http"),
      port: z.number().int().min(1).max(65535),
    });
    const startup = AbortSignal.any([signal, AbortSignal.timeout(20_000)]);
    const port = await new Promise<number>((resolve, reject) => {
      const aborted = () => reject(new Error("workerd startup interrupted or timed out"));
      startup.addEventListener("abort", aborted, { once: true });
      const finish = (port: number) => {
        startup.removeEventListener("abort", aborted);
        resolve(port);
      };
      reader.on("line", (line) => {
        try {
          const event = listen.safeParse(JSON.parse(line));
          if (event.success) finish(event.data.port);
        } catch {
          reject(new Error("workerd emitted malformed readiness JSON"));
        }
      });
      void ended.then(
        () => reject(new Error(`workerd stopped before readiness: ${redact(diagnostics)}`)),
        reject,
      );
      if (startup.aborted) aborted();
    });
    signal.throwIfAborted();
    return { port, close, diagnostics: () => redact(diagnostics) };
  } catch (error) {
    try {
      await close();
    } catch (cleanup) {
      if (cleanup === error) throw error;
      throw new AggregateError([error, cleanup], "workerd startup and cleanup failed");
    }
    throw error;
  }
}
