const hostname = "site.prod.hosts.keepthisalive.com";

export const fleet = {
  site: "keepthisalive.com",
  start: "start.keepthisalive.com",
  hostname,
  parent: `publishers.${hostname}`,
} as const;
