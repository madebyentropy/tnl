// frame pretty-printed JSON or NDJSON without saving raw Worker invocations.
// bounded non-JSON text is classified in memory and is never returned.
export function workerTailDecoder(
  accept: (value: unknown) => void,
  invalid: () => void,
  notice: (value: string) => void,
) {
  let document = "",
    text = "",
    depth = 0,
    quoted = false,
    escaped = false;
  function flushText() {
    if (text.trim()) notice(text);
    text = "";
  }
  return {
    push(chunk: string) {
      for (const character of chunk) {
        if (depth === 0) {
          if (character === "{") {
            flushText();
            document = "{";
            depth = 1;
            quoted = escaped = false;
          } else if (character === "\n") flushText();
          else if (text.length < 4096) text += character;
          continue;
        }
        if (document.length < 262_145) document += character;
        if (quoted) {
          if (escaped) escaped = false;
          else if (character === "\\") escaped = true;
          else if (character === '"') quoted = false;
        } else if (character === '"') quoted = true;
        else if (character === "{") depth++;
        else if (character === "}") depth--;
        if (depth === 0) {
          if (document.length > 262_144) invalid();
          else {
            let value: unknown;
            try {
              value = JSON.parse(document);
            } catch {
              invalid();
              document = "";
              continue;
            }
            accept(value);
          }
          document = "";
        }
      }
    },
    end() {
      if (depth !== 0) invalid();
      flushText();
    },
  };
}
