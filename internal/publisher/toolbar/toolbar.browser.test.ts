import {
  test,
  expect,
  comment,
  targetAnchor,
  withinViewport,
  focusWithin,
} from "./browser.fixture.ts";

test("page code headers cannot cover feedback or intercept its controls", async ({
  page,
  feedback,
}) => {
  await feedback.open();
  await feedback.openList();
  const dialog = page.getByRole("dialog");
  const bounds = await dialog.boundingBox();
  if (!bounds) throw new Error("feedback dialog has no bounds");
  await page.evaluate((top) => {
    const style = document.createElement("style");
    style.nonce = "toolbar-test";
    style.textContent = `
      #code-header {
        position: fixed; top: ${top}px; left: 0; right: 0;
        height: 48px; z-index: 11; background: red;
      }
    `;
    const header = document.createElement("button");
    header.id = "code-header";
    header.textContent = "Copy code";
    header.addEventListener("click", () => {
      header.dataset.clicked = "true";
    });
    document.head.append(style);
    document.body.append(header);
  }, bounds.y);
  const close = page.getByRole("button", { name: "Close feedback" });
  const control = await close.boundingBox();
  if (!control) throw new Error("feedback close button has no bounds");
  await expect
    .poll(() =>
      page.evaluate(({ x, y }) => document.elementFromPoint(x, y)?.matches("[data-tnl-feedback]"), {
        x: control.x + control.width / 2,
        y: control.y + control.height / 2,
      }),
    )
    .toBe(true);
  await close.click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole("button", { name: "Copy code", exact: true }).click();
  await expect(page.locator("#code-header")).toHaveAttribute("data-clicked", "true");
});

test("an element comment can be posted, dismissed, reopened, replied to, and resolved", async ({
  page,
  feedback,
}) => {
  await feedback.open();
  await feedback.openList();
  const input = page.getByRole("textbox", { name: "Feedback", exact: true });
  const text = "Keep the preview open after publishing.";
  await test.step("pick an element without activating the app", async () => {
    await input.fill(text);
    await page.getByRole("button", { name: "Pick element" }).click();
    await page.getByRole("button", { name: "Publish preview", exact: true }).click();
    await expect(page.locator("#target")).not.toHaveAttribute("data-clicks");
    await expect(page.locator(".draft-pin")).toBeVisible();
    await expect(input).toHaveValue(text);
    await withinViewport(page.getByRole("dialog"), page);
  });
  const saved = feedback.hold(
    (request) =>
      request.method() === "POST" && new URL(request.url()).pathname === "/__tnl/feedback",
  );
  await test.step("wait for server acceptance before showing the thread", async () => {
    await page.getByRole("button", { name: "Send feedback" }).click();
    await saved.entered;
    await expect(input).toHaveValue(text);
    await expect(page.getByRole("heading", { name: text })).toHaveCount(0);
    saved.release();
    await expect(page.getByRole("heading", { name: text })).toBeVisible();
    const posts = feedback.requests.filter((request) => request.method === "POST");
    expect(posts).toHaveLength(1);
    expect(posts[0]?.body).toMatchObject({
      text,
      anchor: { selectors: expect.arrayContaining(["#target"]) },
    });
  });
  const pin = page.getByRole("button", { name: "Show pinned feedback: " + text });
  await test.step("dismiss and reopen from the persistent pin", async () => {
    await page.getByRole("button", { name: "Close feedback" }).click();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(pin).toBeVisible();
    await expect(pin).toBeFocused();
    await page.reload();
    await pin.click();
    await expect(page.getByRole("heading", { name: text })).toBeVisible();
    await withinViewport(page.getByRole("dialog"), page);
  });
  await test.step("reply and preserve the conversation through resolution", async () => {
    await page.getByRole("textbox", { name: "Reply", exact: true }).fill("Agreed. Keep it open.");
    await page.getByRole("button", { name: "Send reply" }).click();
    await expect(page.getByRole("list", { name: "History" })).toContainText(
      "Agreed. Keep it open.",
    );
    await expect(page.getByRole("textbox", { name: "Reply", exact: true })).toHaveValue("");
    await page.getByRole("button", { name: "Resolve", exact: true }).click();
    await expect(page.getByRole("button", { name: "Reopen", exact: true })).toBeEnabled();
    await page.getByRole("button", { name: "Back to list" }).click();
    await expect(page.getByRole("button", { name: "View " + text })).toHaveCount(0);
    await page.getByRole("tab", { name: "Resolved", exact: true }).click();
    await page.getByRole("button", { name: "View " + text }).click();
    await expect(page.getByRole("list", { name: "History" })).toContainText(
      "Agreed. Keep it open.",
    );
    await page.getByRole("button", { name: "Reopen", exact: true }).click();
    await expect(page.getByRole("button", { name: "Resolve", exact: true })).toBeEnabled();
    await page.getByRole("button", { name: "Back to list" }).click();
    await page.getByRole("tab", { name: "Open", exact: true }).click();
    await expect(page.getByRole("button", { name: "View " + text })).toBeVisible();
  });
});

test("a failed response retries the frozen report once without duplicating the comment", async ({
  page,
  feedback,
}) => {
  feedback.loseNextReportResponse = true;
  await feedback.open();
  await feedback.openList();
  const input = page.getByRole("textbox", { name: "Feedback", exact: true });
  await input.fill("A durable comment");
  await page.getByRole("button", { name: "Send feedback" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(input).toHaveValue("A durable comment");
  await page.getByRole("button", { name: "Send feedback" }).click();
  await expect(page.getByRole("heading", { name: "A durable comment" })).toBeVisible();
  const posts = feedback.requests.filter((request) => request.method === "POST");
  expect(posts).toHaveLength(2);
  expect(posts[0]?.key).toBeTruthy();
  expect(posts[1]).toEqual(posts[0]);
  expect(feedback.threads.size).toBe(1);
});

test("drafts survive dismissal and reload without submitting", async ({ page, feedback }) => {
  await feedback.open();
  await feedback.openList();
  const input = page.getByRole("textbox", { name: "Feedback", exact: true });
  await input.fill("Still thinking");
  await page.getByRole("button", { name: "Pick element" }).click();
  await page.getByRole("button", { name: "Publish preview", exact: true }).click();
  await page.getByRole("button", { name: "Remove selected element" }).click();
  await expect(page.locator(".draft-pin")).toHaveCount(0);
  await expect(input).toHaveValue("Still thinking");
  await page.getByRole("button", { name: "Close feedback" }).click();
  await feedback.openList();
  await expect(input).toHaveValue("Still thinking");
  await page.reload();
  await feedback.openList();
  await expect(input).toHaveValue("Still thinking");
  expect(feedback.requests.filter((request) => request.method === "POST")).toEqual([]);
});

test("tabs preserve separate scroll positions and the composer through a slow response", async ({
  page,
  feedback,
}) => {
  feedback.seed(
    ...Array.from({ length: 20 }, (_, index) => comment(index, `Open comment ${index}`)),
  );
  feedback.seed(
    ...Array.from({ length: 20 }, (_, index) => ({
      ...comment(100 + index, `Resolved comment ${index}`),
      state: "resolved" as const,
    })),
  );
  const response = feedback.hold(
    (request) => new URL(request.url()).searchParams.get("state") === "resolved",
  );
  await feedback.open();
  await feedback.openList();
  const input = page.getByRole("textbox", { name: "Feedback", exact: true });
  await input.fill("Keep this draft");
  const dialog = page.getByRole("dialog");
  const bounds = await dialog.boundingBox();
  const composer = await input.boundingBox();
  const list = page.getByRole("region", { name: "Feedback list" });
  await page
    .getByRole("button", { name: "View Open comment 0", exact: true })
    .scrollIntoViewIfNeeded();
  await expect.poll(() => list.evaluate((node) => node.scrollTop)).toBeGreaterThan(0);
  const openTop = await list.evaluate((node) => node.scrollTop);
  const previousList = await list.evaluateHandle((node) => node);
  await page.getByRole("tab", { name: "Resolved" }).click();
  await response.entered;
  await expect(list).toHaveAttribute("aria-busy", "true");
  await expect(page.locator(".feedback-row")).toHaveCount(0);
  expect(await dialog.boundingBox()).toEqual(bounds);
  expect(await input.boundingBox()).toEqual(composer);
  response.release();
  await page
    .getByRole("button", { name: "View Resolved comment 5", exact: true })
    .scrollIntoViewIfNeeded();
  await expect.poll(() => list.evaluate((node) => node.scrollTop)).toBeGreaterThan(0);
  const resolvedTop = await list.evaluate((node) => node.scrollTop);
  expect(await previousList.evaluate((node) => node.isConnected)).toBe(false);
  await previousList.evaluate((node) => {
    node.dispatchEvent(new Event("scroll"));
  });
  await previousList.dispose();
  const open = page.getByRole("tab", { name: "Open", exact: true });
  const resolved = page.getByRole("tab", { name: "Resolved", exact: true });
  await open.click();
  await expect.poll(() => list.evaluate((node) => node.scrollTop)).toBe(openTop);
  await open.focus();
  await page.keyboard.press("ArrowRight");
  await expect(resolved).toBeFocused();
  await expect(resolved).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("tabpanel", { name: "Resolved" })).toBeVisible();
  await expect.poll(() => list.evaluate((node) => node.scrollTop)).toBe(resolvedTop);
  await page.keyboard.press("Home");
  await expect(open).toBeFocused();
  await expect.poll(() => list.evaluate((node) => node.scrollTop)).toBe(openTop);
  for (let cycle = 0; cycle < 3; cycle++) {
    await page.keyboard.press("End");
    await expect(resolved).toBeFocused();
    await expect.poll(() => list.evaluate((node) => node.scrollTop)).toBe(resolvedTop);
    await page.keyboard.press("Home");
    await expect(open).toBeFocused();
    await expect.poll(() => list.evaluate((node) => node.scrollTop)).toBe(openTop);
  }
  expect(await dialog.boundingBox()).toEqual(bounds);
  expect(await input.boundingBox()).toEqual(composer);
  await expect(input).toHaveValue("Keep this draft");
});

test("the account menu dismisses with Escape and keeps the list and draft in place", async ({
  page,
  feedback,
}) => {
  await feedback.open();
  await feedback.openList();
  const dialog = page.getByRole("dialog");
  const input = page.getByRole("textbox", { name: "Feedback", exact: true });
  await input.fill("Keep this draft");
  const bounds = await dialog.boundingBox();
  const account = page.getByRole("button", { name: "Account: Sam" });
  await account.click();
  await withinViewport(page.getByRole("menu"), page);
  // exercise immediate dismissal too, before the menu's focus scope may settle.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(account).toBeFocused();
  await expect(input).toHaveValue("Keep this draft");
  expect(await dialog.boundingBox()).toEqual(bounds);
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menuitem", { name: "Switch account" })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeFocused();
  await page.keyboard.press("s");
  await expect(page.getByRole("menuitem", { name: "Switch account" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(account).toBeFocused();
  await expect(dialog).toBeVisible();
});

test("sign-out hides private feedback immediately and uses a compact recovery panel", async ({
  page,
  feedback,
}) => {
  feedback.seed(comment(1, "Private feedback", targetAnchor));
  const logout = feedback.hold(
    (request) => new URL(request.url()).pathname === "/__tnl/team/logout",
  );
  await feedback.open();
  await feedback.openList();
  await page.getByRole("textbox", { name: "Feedback", exact: true }).fill("Private draft");
  const bounds = await page.getByRole("dialog").boundingBox();
  await page.getByRole("button", { name: "Account: Sam" }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await logout.entered;
  await expect(page.getByText("Signing out…", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Feedback list" })).toHaveCount(0);
  await expect(page.locator(".pin")).toHaveCount(0);
  await expect
    .poll(async () => {
      const box = await page.getByRole("dialog").boundingBox();
      return !!box && box.width === bounds?.width && box.height < 260;
    })
    .toBe(true);
  logout.release();
  await expect(page.getByRole("link", { name: "Sign in", exact: true })).toBeVisible();
  await expect
    .poll(async () => (await page.getByRole("dialog").boundingBox())?.height ?? Infinity)
    .toBeLessThan(260);
  await page.reload();
  await page.getByRole("button", { name: "Open tnl feedback" }).click();
  await expect(page.getByRole("link", { name: "Sign in", exact: true })).toBeVisible();
  await expect(page.locator(".pin")).toHaveCount(0);
});

test("denied feedback shows the verified browser name in a content-sized panel", async ({
  page,
  feedback,
}) => {
  feedback.account = "Sam Rivera";
  await page.route("**/__tnl/feedback/session", (route) => route.fulfill({ status: 403 }));
  await feedback.open();
  await page.getByRole("button", { name: "Open tnl feedback" }).click();
  await expect(page.getByText("Feedback is unavailable for this preview.")).toBeVisible();
  await expect
    .poll(async () => (await page.getByRole("dialog").boundingBox())?.height ?? Infinity)
    .toBeLessThan(260);
  await page.getByRole("button", { name: "Account: Sam Rivera" }).click();
  await expect(page.getByRole("menu")).toContainText("Signed in as Sam Rivera");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toBeHidden();
  await expect(page.getByRole("dialog")).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Feedback", exact: true })).toHaveCount(0);
  expect(feedback.requests.some((request) => request.path === "/__tnl/feedback")).toBe(false);
});

test("switching accounts opens sign-in and clears the old account's draft", async ({
  page,
  feedback,
}) => {
  await feedback.open();
  await feedback.openList();
  await page.getByRole("textbox", { name: "Feedback", exact: true }).fill("Sam's draft");
  await page.getByRole("button", { name: "Account: Sam" }).click();
  const popupReady = page.waitForEvent("popup");
  await page.getByRole("menuitem", { name: "Switch account" }).click();
  const popup = await popupReady;
  await expect(popup.getByRole("button", { name: "Open tnl feedback" })).toBeVisible();
  await expect(page.getByText("Switching account…", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Check sign-in" }).click();
  await expect(page.getByRole("button", { name: "Account: Alex" })).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Feedback", exact: true })).toHaveValue("");
  await popup.close();
});

test("failed sign-out keeps recovery visible and private feedback hidden", async ({
  page,
  feedback,
}) => {
  feedback.seed(comment(1, "Private feedback", targetAnchor));
  await page.route("**/__tnl/team/logout", (route) => route.fulfill({ status: 503 }));
  await feedback.open();
  await feedback.openList();
  await page.getByRole("button", { name: "Account: Sam" }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("button", { name: "Retry sign out" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Feedback list" })).toHaveCount(0);
  await expect(page.locator(".pin")).toHaveCount(0);
  await page.unroute("**/__tnl/team/logout");
  await page.getByRole("button", { name: "Retry sign out" }).click();
  await expect(page.getByRole("link", { name: "Sign in", exact: true })).toBeVisible();
});

test("Shadow DOM keyboard focus and the mobile composer stay usable under CSP", async ({
  page,
  feedback,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await feedback.open();
  const launcher = page.getByRole("button", { name: "Open tnl feedback" });
  await launcher.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeFocused();
  for (let index = 0; index < 3; index++) {
    await page.keyboard.press("Tab");
    await focusWithin(dialog);
  }
  await page.getByRole("textbox", { name: "Feedback", exact: true }).fill("Mobile draft");
  // headless Chrome has no OS keyboard; deliver the visual viewport event it produces.
  await page.evaluate(() => {
    if (!visualViewport) throw new Error("missing visual viewport");
    Object.defineProperty(visualViewport, "height", { configurable: true, value: 480 });
    visualViewport.dispatchEvent(new Event("resize"));
  });
  const send = page.getByRole("button", { name: "Send feedback" });
  await expect
    .poll(async () => {
      const box = await send.boundingBox();
      return !!box && box.y + box.height <= 480;
    })
    .toBe(true);
  const box = await send.boundingBox();
  expect(box && box.y + box.height).toBeLessThanOrEqual(480);
  expect(box?.height).toBeGreaterThanOrEqual(44);
  await page.evaluate(() => {
    if (visualViewport) {
      Reflect.deleteProperty(visualViewport, "height");
      visualViewport.dispatchEvent(new Event("resize"));
    }
  });
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(launcher).toBeFocused();
  expect(
    await page.evaluate(() =>
      performance.getEntriesByType("resource").some((entry) => entry.name.endsWith(".woff2")),
    ),
  ).toBe(false);
});

test("page appearance and reduced motion apply to the toolbar", async ({ page, feedback }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await feedback.open();
  await feedback.openList();
  const host = page.locator("[data-tnl-feedback]");
  for (const theme of ["dark", "light"]) {
    await page.evaluate((theme) => {
      document.documentElement.dataset.theme = theme;
    }, theme);
    await expect(host).toHaveAttribute("data-appearance", theme);
    await withinViewport(page.getByRole("dialog"), page);
  }
  await page.evaluate(() => {
    document.documentElement.dataset.theme = "dark";
    document.documentElement.style.colorScheme = "only light";
  });
  await expect(host).toHaveAttribute("data-appearance", "light");
  await expect(page.locator(".feedback-list")).toHaveCSS("animation-name", "none");
  await expect(page.getByRole("dialog")).toHaveCSS("border-top-left-radius", "4px");
  await expect(page.getByRole("dialog")).not.toHaveCSS("box-shadow", "none");
});
