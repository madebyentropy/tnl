import { defineConfig } from "@madebyentropy/tnl/config";
import { fleet } from "./src/fleet.ts";

export default defineConfig({
  environments: {
    prod: {
      via: "keepalive",
      domain: "hosts.keepthisalive.com",
      services: {
        production: {
          public: true,
          http: { app: true, access: "anonymous", exposePath: true },
          hostname: fleet.hostname,
          publisherAddresses: true,
        },
      },
    },
  },
});
