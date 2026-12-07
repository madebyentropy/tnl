<p align="center">
  <img src=".github/logo.svg" width="100" alt="tnl" />
</p>
<p align="center">
  tunnels for local apps and private services.
  <br/>
  made by <a href="https://madebyentropy.com">entropy</a>
  <br/><br/>
  <i>hosted <code>tnl</code> is in private beta. email <a href="mailto:chase@tnl.dev?subject=tnl.dev%20beta%20access&amp;body=I'd%20like%20to%20try%20https%3A%2F%2Ftnl.dev.%20My%20email%20is%3A">chase@tnl.dev</a> for access,
  feel free to <a href="https://tnl.dev/docs/self-hosting">self-host</a>, or check out the <a href="https://tnl.dev/demo">live demo</a>.</i>
</p>
<br/>

Give your local app an HTTPS URL you can share, or connect to a service on a private network. It's like if Tailscale and Cloudflare Tunnel had a baby. And that baby came with a great devex.

| in dev                                                                                                            | in prod                                                                                                 |
| ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `tnl` gives every Git worktree its own unique HTTPS URL. Traffic stays encrypted from the browser to your laptop. | Connect to private databases, Kubernetes APIs, and other services from your laptop, CI, or application. |

## start developing

Install the package and initialize your project:

```bash
pnpm add -D @madebyentropy/tnl
pnpm exec tnl init
```

`pnpm exec tnl init` creates `tnl.config.ts` and adds your framework integration. For example, with Vite, it adds `tnl()` alongside your existing plugins:

```ts
// vite.config.ts
import { defineConfig } from "vite";
import tnl from "@madebyentropy/tnl/vite";

export default defineConfig({
  plugins: [tnl()],
});
```

Start your app (for example, with `vite dev`). It runs locally without a `tnl` account. Sign in with `pnpm exec tnl auth login` to get a public URL. By default, visitors need a sign-in, share link, or token. Hot reloading, WebSockets, SSE, and streaming responses are supported.

Already have an app listening on port 3000? Run `pnpm exec tnl publish 3000`.

See [Vite setup](https://tnl.dev/docs/vite#add-the-vite-plugin), [other frameworks](https://tnl.dev/docs/frameworks), and [installation options](https://tnl.dev/docs/installation).

## run worktrees side by side

Commit your `tnl` setup, then leave the app running in your main checkout. In another terminal, create a worktree and start the app:

```bash
git worktree add ../perf
cd ../perf
pnpm install --frozen-lockfile
pnpm dev
```

```text
┌──[ one repo, two worktrees ]────┐
│                                 │
│           your browser          │
│                │                │
│       HTTPS: *.example.com      │
│                ↓                │
│           tnl ingress           │
│     (hosted or self-hosted)     │
│                │                │
│       direct UDP or relay       │
│                ↓                │
│           your laptop           │
│                │                │
│        ┌───────┴───────┐        │
│        ↓               ↓        │
│    tnl (main)      tnl (perf)   │
│     app-demo     app-demo-perf  │
│        │               │        │
│        ↓               ↓        │
│  localhost:5173 localhost:5174  │
│                                 │
└─────────────────────────────────┘
```

Vite and Next.js can choose another port when the preferred one is taken, and `tnl` publishes the port they actually open. Restarting either checkout reuses its URL. See [worktree setup](https://tnl.dev/docs/development#develop-in-parallel-worktrees).

## share it and get feedback

With your app running, create a share link from its project directory:

```bash
pnpm exec tnl share --expires-in 7d
```

The link expires after a week and can be revoked early. Keep your app running while reviewers use it.

Add `feedback: true` to `tnl.config.ts` and restart your app to enable inline feedback. You can also leave notes for your coding agent:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/feedback-chat-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset=".github/feedback-chat-light.png" />
  <img src=".github/feedback-chat-light.png" width="1180" alt="A feedback thread pinned to selected code in the chat example, with a comment from Sam and a reply from Alex." />
</picture>

```bash
pnpm exec tnl feedback list
```

You or your agent can read and resolve feedback from the CLI. See [sharing and feedback](https://tnl.dev/docs/sharing#read-and-resolve-feedback).

## register your callbacks once

Enable OAuth callbacks, declare webhooks, or use both in `tnl.config.ts`:

```ts
export default defineConfig({
  // ...existing configuration
  oauth: true,
  // and/or
  webhooks: {
    payments: {
      service: "app",
      path: "/webhooks/stripe",
      provider: "stripe",
    },
  },
});
```

Register one OAuth callback URL with your provider. It stays the same across worktrees and returns the browser to the worktree that started login:

```text
┌──[ one OAuth callback ]─────────┐
│                                 │
│   perf      GitHub    callback  │
│  worktree             (shared)  │
│     │          │          │     │
│     │ 1. login │          │     │
│     ├─────────→│          │     │
│     │          │ 2. back  │     │
│     │          ├─────────→│     │
│     │          │          │     │
│     │ 3. back to perf     │     │
│     │←─────────┼──────────┤     │
│     │          │          │     │
│                                 │
│  shared by all worktrees:       │
│  oauth-demo.example.com         │
│  /auth/callback                 │
│                                 │
└─────────────────────────────────┘
```

Webhooks also use one stable URL. Each event goes to all running worktrees:

```text
┌──[ one webhook, all worktrees ]─┐
│                                 │
│          Stripe webhook         │
│                │                │
│                ↓                │
│      hooks-demo.example.com     │
│         /webhooks/stripe        │
│                │                │
│        ┌───────┴───────┐        │
│        ↓               ↓        │
│  main checkout   perf worktree  │
│                                 │
└─────────────────────────────────┘
```

You can also select a single webhook receiver. See [OAuth setup](https://tnl.dev/docs/oauth#register-one-oauth-callback-for-your-worktrees) and [webhook providers](https://tnl.dev/docs/webhooks).

## connect to prod

Run a `tnl` publisher inside your private network. Traffic between the `tnl` client and publisher uses end-to-end [post-quantum encryption](https://tnl.dev/docs/security#post-quantum-encryption). It takes a direct UDP path when possible and falls back to relays, which can't read the traffic. Your database or Kubernetes API stays private:

```text
┌──[ private services ]──────────┐
│                                │
│      your laptop / CI / app    │
│                │               │
│        ┌───────┴───────┐       │
│        ↓               ↓       │
│    direct UDP      tnl relay   │
│  when possible      fallback   │
│        │               │       │
│        └───────┬───────┘       │
│                │               │
│                ↓               │
│    tnl publisher in your VPC   │
│                │               │
│        ┌───────┴───────┐       │
│        ↓               ↓       │
│    PostgreSQL  Kubernetes API  │
│                                │
└────────────────────────────────┘
```

Once a publisher is running in your network and a PostgreSQL service named `orders` is configured in your `production` deployment, connect from your project's directory:

```bash
pnpm exec tnl connect orders --deployment production
```

Team members use the printed connection settings with `psql` or their database driver and their normal database credentials. Kubernetes works with `kubectl` and your cluster's existing credentials.

See [private-service setup](https://tnl.dev/docs/private-services) and [running a publisher in AWS](https://tnl.dev/docs/aws-publishers).

### or from CI

Use GitHub OIDC for short-lived access to your private database. Add `tnl` before your migration step:

```yaml
# .github/workflows/migrate.yml
permissions:
  contents: read
  id-token: write
steps:
  # after checkout and dependency installation
  - uses: madebyentropy/tnl/connect@<sha>
    with:
      workload: migrate
  - run: pnpm exec drizzle-kit migrate
```

Follow [GitHub Actions setup](https://tnl.dev/docs/github-actions) to let this workflow connect to `orders`. Then configure Drizzle with `tnl`'s [connection settings](https://tnl.dev/docs/node-connections#use-another-driver-or-orm).

## questions

### how is it different from tailscale or cloudflare tunnel?

Tailscale connects devices; `tnl` connects services, with worktree URLs, shared callbacks, and feedback. Cloudflare Tunnel terminates public HTTPS in the cloud. You can also [self-host](https://tnl.dev/docs/self-hosting) `tnl`.

### does `tnl` use post-quantum encryption?

Yes. `tnl` connections use [post-quantum encryption](https://tnl.dev/docs/security#post-quantum-encryption); web previews use it when the browser supports it. Traffic stays encrypted to your laptop or server.

### does it deploy my software?

No. Your app stays on your laptop or server. `tnl` lets other people reach it.

### do visitors need to install `tnl`?

Web previews need only a browser. For private services, use the `tnl` client or SDK, or enable a [public hostname and port](https://tnl.dev/docs/configuration#choose-public-endpoint-access) for supported clients. Access rules apply either way.

### who can connect?

People you allow. Use sign-in, share links, or tokens to [control access](https://tnl.dev/docs/service-access).

### can i use my own domain?

Yes. Run `tnl domain claim`, then add the DNS records it gives you. Once verified, `tnl` manages service DNS and certificates. See [custom domains](https://tnl.dev/docs/domains).

### can i self-host?

Yes. You can [run the whole stack yourself](https://tnl.dev/docs/self-hosting), for free forever.

### how much does it cost?

tnl.dev is free during private beta. Accounts and teams keep a free plan if paid plans arrive.

## contributing

External pull requests are not accepted. Please open an issue to report a bug or suggest a change, or open a fork; we will periodically review ideas from forks.

## license

This project is [BSD-3-Clause licensed](LICENSE).
