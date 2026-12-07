import { defineConfig } from "@madebyentropy/tnl/config";
import { fleet } from "./src/fleet.ts";

export default defineConfig({
  services: { production: { protocol: "http" } },
  deployments: {
    prod: {
      domain: "hosts.keepthisalive.com",
      targets: {
        production: {
          type: "app",
          public: true,
          http: { access: "anonymous", exposePath: true },
          hostname: `site.${fleet.parent}`,
          publisherAliasParent: fleet.parent,
          certificateScope: fleet.parent,
        },
      },
    },
  },
});
