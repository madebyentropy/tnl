import {
  QueryCache,
  QueryClient,
  QueryClientProvider,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Menu } from "@base-ui/react/menu";
import { CSPProvider } from "@base-ui/react/csp-provider";
import { PixelIcon, Wordmark } from "./icon.tsx";
import { useEffect, useRef, useState } from "preact/hooks";
import type { ComponentChildren } from "preact";
import { restoreAnchor, supportedAnchor, type AnchorTarget } from "./anchors.ts";
import type { FeedbackAPI } from "./api.ts";
import { FeedbackError } from "./errors.ts";
import { boundedText, observeActions } from "./evidence.ts";
import { clearDrafts, loadDrafts, saveDrafts, type Drafts, type ReportDraft } from "./drafts.ts";
import { FeedbackList, FeedbackTabs, type FeedbackStatus } from "./list.tsx";
import type { Action, Summary } from "./model.ts";
import { Pins } from "./pins.tsx";
import { Placement, SelectionHint } from "./placement.tsx";
import { Popover } from "./popover.tsx";
import { usePageFeedback } from "./queries.ts";
import { ReportForm } from "./report.tsx";
import { ThreadView } from "./thread.tsx";
import { browserSession, feedbackSession } from "./session.ts";
import { useAppearance } from "./theme.ts";

type Props = { api: FeedbackAPI; document: Document; host: Element };
type View =
  | { kind: "placing" | "list" | "compose" }
  | { kind: "thread"; thread: Summary }
  | { kind: "group"; ids: string[] };

function FeedbackLayer({ api, document, host }: Props) {
  const client = useQueryClient();
  const [active, setActive] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [switching, setSwitching] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const launcher = useRef<HTMLButtonElement>(null);
  const accountTrigger = useRef<HTMLButtonElement>(null);
  const switchForm = useRef<HTMLFormElement>(null);
  const drafts = useRef(new Map<string, Drafts>());
  const actions = useRef<Action[]>([{ type: "navigation", path: document.location.pathname }]);
  const previousAccount = useRef<string | undefined>(undefined);
  const logoutGate = useRef(false);
  useAppearance(document, host);
  useEffect(
    () =>
      observeActions(document, host, (action) => {
        actions.current = [...actions.current.slice(-19), action];
      }),
    [document, host],
  );
  const session = useQuery({
    queryKey: ["feedback-session"],
    queryFn: async ({ signal }) => {
      try {
        const result = await feedbackSession(document, signal);
        signal.throwIfAborted();
        if (!logoutGate.current) setBlocked(false);
        return result;
      } finally {
        if (!signal.aborted && !logoutGate.current) setSwitching(false);
      }
    },
    enabled: !logoutGate.current,
    retry: false,
    refetchInterval: switching ? false : 30_000,
  });
  const account =
    session.data?.signed_in && session.data.identity_id
      ? session.data.service_id + ":" + session.data.identity_id
      : undefined;
  useEffect(() => {
    const window = document.defaultView;
    if (!switching || !window) return;
    const resume = () => {
      if (!logoutGate.current) void session.refetch();
    };
    window.addEventListener("focus", resume);
    return () => window.removeEventListener("focus", resume);
  }, [document, switching, session.refetch]);
  useEffect(() => {
    if (account && previousAccount.current && account !== previousAccount.current) {
      drafts.current.clear();
      actions.current = [];
      clearDrafts(document);
    }
    if (account) previousAccount.current = account;
  }, [account, document]);
  useEffect(() => {
    const channel =
      typeof BroadcastChannel === "undefined"
        ? undefined
        : new BroadcastChannel("tnl-feedback-session");
    if (channel)
      channel.onmessage = () => {
        setBlocked(true);
        drafts.current.clear();
        clearDrafts(document);
        if (!logoutGate.current) void session.refetch();
      };
    return () => channel?.close();
  }, [document]);
  function forget() {
    setAccountOpen(false);
    setBlocked(true);
    drafts.current.clear();
    actions.current = [];
    clearDrafts(document);
  }
  const logout = useMutation({
    onMutate: () => {
      logoutGate.current = true;
      forget();
      return client.cancelQueries();
    },
    mutationFn: async () => {
      const response = await document.defaultView?.fetch("/__tnl/team/logout", {
        method: "POST",
        credentials: "same-origin",
      });
      if (!response?.ok) throw new FeedbackError("unavailable");
    },
    onSuccess: async () => {
      await client.cancelQueries();
      client.removeQueries({ queryKey: ["browser-session"] });
      logoutGate.current = false;
      client.setQueryData(["feedback-session"], {
        signed_in: false,
        service_id: "",
        read_allowed: false,
        write_allowed: false,
      });
      if (typeof BroadcastChannel !== "undefined") {
        const channel = new BroadcastChannel("tnl-feedback-session");
        channel.postMessage("changed");
        channel.close();
      }
      setBlocked(false);
    },
  });
  const allowed = !blocked && !session.isError && session.data?.read_allowed && account;
  const path = document.location.pathname + document.location.search;
  const expired = session.error instanceof FeedbackError && session.error.code === "access_expired";
  const identity = useQuery({
    queryKey: ["browser-session", session.errorUpdatedAt],
    queryFn: ({ signal }) => browserSession(document, signal),
    enabled: expired && !logoutGate.current && !switching,
    retry: false,
  });
  const close = () => setActive(false);
  const signedIn = session.isError
    ? !identity.isError && identity.data?.signed_in
    : session.data?.signed_in;
  const accountName = signedIn
    ? session.isError
      ? identity.data?.display_name
      : session.data?.display_name
    : undefined;
  const accountMenu = (signedIn || (expired && !identity.data)) && (
    <Menu.Root modal={false} open={accountOpen} onOpenChange={setAccountOpen}>
      <Menu.Trigger
        ref={accountTrigger}
        type="button"
        class="text-button account-button"
        aria-label={accountName ? `Account: ${accountName}` : "Account"}
        title={accountName}
        disabled={logoutGate.current || switching}
      >
        <span class="account-name">{accountName ?? "Account"}</span>
        <PixelIcon name="down" />
      </Menu.Trigger>
      <Menu.Portal container={host.shadowRoot ?? (host instanceof HTMLElement ? host : null)}>
        <Menu.Positioner
          className="account-menu-positioner"
          side="bottom"
          align="end"
          sideOffset={4}
          collisionPadding={12}
        >
          <Menu.Popup className="menu surface" finalFocus={accountTrigger}>
            <Menu.List>
              <div class="menu-label">
                {accountName ? (
                  <>
                    Signed in as <strong>{accountName}</strong>
                  </>
                ) : identity.isError ? (
                  "Could not check sign-in."
                ) : (
                  "Checking sign-in…"
                )}
              </div>
              <Menu.Separator className="menu-rule" />
              <Menu.Item
                onClick={() => {
                  switchForm.current?.requestSubmit();
                }}
              >
                Switch account
              </Menu.Item>
              <Menu.Item onClick={() => logout.mutate()}>Sign out</Menu.Item>
            </Menu.List>
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
  return (
    <>
      <form
        ref={switchForm}
        hidden
        method="POST"
        target="_blank"
        action={"/__tnl/team/switch?return=" + encodeURIComponent(path)}
        onSubmit={() => {
          // keep the native form connected while the account menu and its panel are replaced.
          forget();
          setSwitching(true);
          void client.cancelQueries();
          client.removeQueries({ queryKey: ["browser-session"] });
        }}
      />
      <div class="toolbar">
        <button
          ref={launcher}
          type="button"
          class="launcher"
          aria-label="Open tnl feedback"
          title="tnl feedback"
          aria-expanded={active}
          onClick={() => setActive(!active)}
        >
          <Wordmark />
        </button>
      </div>
      {allowed ? (
        <AccountFeedback
          key={account}
          api={api}
          document={document}
          host={host}
          open={active}
          show={() => setActive(true)}
          writable={session.data?.write_allowed === true}
          fallback={launcher.current ?? host}
          initial={drafts.current.get(account) ?? loadDrafts(document, account)}
          recentActions={() => actions.current.slice(-20)}
          remember={(value) => {
            const kept = {
              ...value,
              report: value.report?.text.trim() || value.report?.target ? value.report : undefined,
            };
            drafts.current.set(account, kept);
            saveDrafts(document, account, kept);
          }}
          close={close}
          accountMenu={accountMenu}
          accessLost={() => {
            setBlocked(true);
            void session.refetch();
          }}
        />
      ) : (
        active && (
          <Popover
            document={document}
            fallback={launcher.current ?? host}
            title="tnl feedback"
            close={close}
            layout="compact"
            actions={accountMenu}
          >
            <div class="recovery">
              {logout.isPending ? (
                <p role="status">Signing out…</p>
              ) : logout.error ? (
                <>
                  <p role="alert">Could not sign out.</p>
                  <button type="button" onClick={() => logout.mutate()}>
                    Retry sign out
                  </button>
                </>
              ) : session.isError && !expired ? (
                <>
                  <p role="status">Could not check access.</p>
                  <button type="button" onClick={() => void session.refetch()}>
                    Retry
                  </button>
                </>
              ) : switching ? (
                <>
                  <p role="status">Switching account…</p>
                  <p class="muted">Finish signing in in the new tab.</p>
                  <button
                    type="button"
                    disabled={session.isFetching}
                    onClick={() => void session.refetch()}
                  >
                    {session.isFetching ? "Checking…" : "Check sign-in"}
                  </button>
                </>
              ) : session.isPending || (expired && identity.isPending) ? (
                <p role="status">Checking access…</p>
              ) : expired && identity.isError ? (
                <>
                  <p role="status">Could not check sign-in.</p>
                  <button type="button" onClick={() => void identity.refetch()}>
                    Retry
                  </button>
                </>
              ) : expired && signedIn ? (
                <>
                  <p>Feedback is unavailable for this preview.</p>
                  <button type="button" onClick={() => void session.refetch()}>
                    Retry
                  </button>
                </>
              ) : (
                <>
                  <p>Sign in to view feedback.</p>
                  <a
                    class="account-link"
                    href={"/__tnl/team/login?return=" + encodeURIComponent(path)}
                    target="_blank"
                    rel="noopener noreferrer"
                    onClick={() => setSwitching(true)}
                  >
                    Sign in
                  </a>
                </>
              )}
            </div>
          </Popover>
        )
      )}
    </>
  );
}

function AccountFeedback(
  props: Props & {
    writable: boolean;
    open: boolean;
    show: () => void;
    fallback: Element;
    initial: Drafts;
    remember: (drafts: Drafts) => void;
    accessLost: () => void;
    close: () => void;
    accountMenu: ComponentChildren;
    recentActions: () => Action[];
  },
) {
  const notify = useRef(props.accessLost);
  notify.current = props.accessLost;
  const [client] = useState(() => {
    const onError = (error: Error) => {
      if (
        error instanceof FeedbackError &&
        (error.code === "sign_in_required" || error.code === "access_expired")
      )
        notify.current();
    };
    return new QueryClient({
      queryCache: new QueryCache({ onError }),
      defaultOptions: {
        queries: { retry: false, gcTime: 60_000 },
        mutations: { retry: false, onError },
      },
    });
  });
  useEffect(
    () => () => {
      void client.cancelQueries();
      client.clear();
    },
    [client],
  );
  return (
    <QueryClientProvider client={client}>
      <AuthorizedFeedback {...props} />
    </QueryClientProvider>
  );
}

function AuthorizedFeedback({
  api,
  document,
  host,
  writable,
  open,
  show,
  fallback,
  initial,
  remember,
  close,
  accountMenu,
  recentActions,
}: Parameters<typeof AccountFeedback>[0]) {
  const [path, setPath] = useState(document.location.pathname + document.location.search);
  const [view, setView] = useState<View>({ kind: "list" });
  const [focusComposer, setFocusComposer] = useState(0);
  const [drafts, setDrafts] = useState(initial);
  const [status, setStatus] = useState<FeedbackStatus>("open");
  const positions = useRef({ open: { top: 0 }, resolved: { top: 0 }, group: { top: 0 } });
  const [restored, setRestored] = useState<string>();
  const client = useQueryClient();
  const query = usePageFeedback(api, undefined, status, open);
  const pageQuery = usePageFeedback(api, path, "open");
  useEffect(() => {
    if (pageQuery.hasNextPage && !pageQuery.isFetching && !pageQuery.isError)
      void pageQuery.fetchNextPage();
  }, [pageQuery.hasNextPage, pageQuery.isFetching, pageQuery.isError, pageQuery.fetchNextPage]);
  const pageThreads = [
    ...new Map(
      (pageQuery.data?.pages.flatMap((page) => page.threads) ?? []).map((thread) => [
        thread.id,
        thread,
      ]),
    ).values(),
  ];
  const threads = [
    ...new Map(
      (query.data?.pages.flatMap((page) => page.threads) ?? []).map((thread) => [
        thread.id,
        thread,
      ]),
    ).values(),
  ];
  const current =
    view.kind === "thread"
      ? (threads.find((thread) => thread.id === view.thread.id) ?? view.thread)
      : undefined;
  function update(value: Drafts) {
    remember(value);
    setDrafts(value);
  }
  const park = () => {
    close();
  };
  useEffect(() => {
    if (!open) {
      setView({ kind: "list" });
      setFocusComposer(0);
    }
  }, [open]);
  useEffect(() => {
    const window = document.defaultView;
    if (!window) return;
    const check = () => setPath(document.location.pathname + document.location.search);
    const timer = window.setInterval(check, 500);
    window.addEventListener("popstate", check);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("popstate", check);
    };
  }, [document]);
  function startComment() {
    show();
    setView({ kind: "compose" });
    setFocusComposer((value) => value + 1);
  }
  useEffect(() => {
    const key = (event: KeyboardEvent) => {
      if (!open) return;
      if (event.defaultPrevented || event.isComposing) return;
      if (event.key === "Escape" && view.kind === "placing") {
        event.preventDefault();
        startComment();
      }
      const target = event.composedPath()[0];
      if (
        target instanceof Element &&
        target.closest("input,textarea,select,[contenteditable],[role=menu]")
      )
        return;
      if (
        event.key.toLowerCase() === "c" &&
        !event.metaKey &&
        !event.ctrlKey &&
        !event.altKey &&
        writable
      ) {
        event.preventDefault();
        startComment();
      }
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [document, open, writable, view.kind, drafts.report]);
  function emptyDraft(): ReportDraft {
    return {
      id: crypto.randomUUID(),
      path,
      title: boundedText(document.title, 256),
      text: "",
      actions: recentActions(),
    };
  }
  function picked(target: AnchorTarget) {
    if (drafts.report && drafts.report.path !== path) return;
    update({
      ...drafts,
      report: {
        ...(drafts.report ?? emptyDraft()),
        target,
        submission: undefined,
      },
    });
    document.getSelection()?.removeAllRanges();
    startComment();
  }
  function select(thread: Summary) {
    show();
    setFocusComposer(0);
    setRestored(thread.id);
    setView({ kind: "thread", thread });
    if (thread.scope.page_path === path) {
      const anchor = supportedAnchor(thread.anchor);
      const restored = anchor ? restoreAnchor(document, anchor) : undefined;
      // native scrolling reveals the target through every nested scroll container.
      restored?.element.scrollIntoView({
        block: document.defaultView?.matchMedia("(max-width: 600px)").matches ? "start" : "center",
        inline: "nearest",
        behavior: "instant",
      });
    }
  }
  const pinned = [...pageThreads];
  if (current?.scope.page_path === path && !pinned.some((thread) => thread.id === current.id))
    pinned.push(current);
  return (
    <>
      {(!open || view.kind !== "placing") && (
        <Pins
          document={document}
          threads={pinned}
          selectedId={open ? current?.id : undefined}
          draft={
            open && view.kind === "compose" && drafts.report?.path === path
              ? drafts.report.target?.anchor
              : undefined
          }
          select={(ids) => {
            const thread = pinned.find((thread) => thread.id === ids[0]);
            if (ids.length === 1 && thread) select(thread);
            else {
              show();
              setView({ kind: "group", ids });
            }
          }}
        />
      )}
      {writable && (!drafts.report || drafts.report.path === path) && (
        <SelectionHint document={document} host={host} picked={picked} selecting={close} />
      )}
      {open &&
        (view.kind === "placing" ? (
          <>
            <div class="placement-instruction surface">
              <span role="status">Pick an element or select text</span>
              <div class="placement-actions">
                <button type="button" class="text-button" autoFocus onClick={startComment}>
                  Cancel
                </button>
              </div>
            </div>
            <Placement document={document} host={host} picked={picked} />
          </>
        ) : current ? (
          <ThreadView
            key={current.id}
            api={api}
            summary={current}
            writable={writable}
            path={path}
            document={document}
            fallback={fallback}
            close={park}
            back={() => setView({ kind: "list" })}
            draft={drafts.replies[current.id] ?? { text: "", key: crypto.randomUUID() }}
            changed={(draft) =>
              update({
                ...drafts,
                replies: {
                  ...Object.fromEntries(Object.entries(drafts.replies).slice(-9)),
                  [current.id]: draft,
                },
              })
            }
          />
        ) : (
          <Popover
            document={document}
            fallback={fallback}
            title="tnl feedback"
            close={park}
            actions={view.kind !== "compose" ? accountMenu : undefined}
            layout={view.kind === "compose" ? "compact" : "list"}
            anchor={
              view.kind === "compose" && drafts.report?.path === path
                ? drafts.report.target?.anchor
                : undefined
            }
            pinId={view.kind === "group" ? view.ids[0] : undefined}
            back={
              view.kind === "compose" || view.kind === "group"
                ? () => setView({ kind: "list" })
                : undefined
            }
          >
            {view.kind === "group" && <p class="group-heading">{view.ids.length} comments here</p>}
            {view.kind !== "compose" && (
              <FeedbackTabs
                grouped={view.kind === "group"}
                status={status}
                change={(next) => {
                  setRestored(undefined);
                  setStatus(next);
                }}
              >
                <FeedbackList
                  key={view.kind === "group" ? "group" : status}
                  query={view.kind === "group" ? pageQuery : query}
                  threads={
                    view.kind === "group"
                      ? pageThreads.filter((thread) => view.ids.includes(thread.id))
                      : threads
                  }
                  resolved={view.kind === "list" && status === "resolved"}
                  select={select}
                  restored={restored}
                  position={positions.current[view.kind === "group" ? "group" : status]}
                />
              </FeedbackTabs>
            )}
            {writable && (
              <>
                {drafts.report && drafts.report.path !== path && (
                  <a class="page-link draft-page" href={drafts.report.path}>
                    {drafts.report.title || drafts.report.path}
                  </a>
                )}
                <ReportForm
                  api={api}
                  draft={drafts.report ?? emptyDraft()}
                  focusRequest={focusComposer}
                  pick={
                    !drafts.report || drafts.report.path === path
                      ? () => {
                          if (!drafts.report) update({ ...drafts, report: emptyDraft() });
                          setView({ kind: "placing" });
                        }
                      : undefined
                  }
                  changed={(report) => update({ ...drafts, report })}
                  saved={(thread) => {
                    update({ ...drafts, report: undefined });
                    void client.invalidateQueries({ queryKey: ["feedback-page"] });
                    select(thread);
                  }}
                />
              </>
            )}
          </Popover>
        ))}
    </>
  );
}

export function Toolbar(props: Props) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } },
      }),
  );
  useEffect(
    () => () => {
      void client.cancelQueries();
      client.clear();
    },
    [client],
  );
  return (
    <CSPProvider nonce={props.host.shadowRoot?.querySelector("style")?.nonce}>
      <QueryClientProvider client={client}>
        <FeedbackLayer {...props} />
      </QueryClientProvider>
    </CSPProvider>
  );
}
