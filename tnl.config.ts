import { defineConfig } from "./packages/ts/src/config.ts";

export default defineConfig({
  team: "tnl-dev",
  environments: {
    local: {
      services: {
        feedback: {
          http: "http://127.0.0.1:5174",
          public: true,
          access: "team",
        },
      },
    },
  },
});
