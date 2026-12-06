import { test, expect, withinViewport } from "./browser.fixture.ts";

for (const width of [320, 390, 600]) {
  test(`the account menu accepts sign-out taps above the mobile sheet at ${width}px`, async ({
    page,
    feedback,
    isMobile,
  }) => {
    test.skip(!isMobile, "uses touchscreen input");
    await page.setViewportSize({ width, height: 844 });
    await feedback.open();
    await page.getByRole("button", { name: "Open tnl feedback" }).tap();
    await expect(page.getByRole("region", { name: "Feedback list" })).toBeVisible();
    await page.getByRole("button", { name: "Account: Sam" }).tap();
    const signOut = page.getByRole("menuitem", { name: "Sign out", exact: true });
    await withinViewport(page.locator(".menu"), page);
    await signOut.tap();
    await expect(page.getByRole("link", { name: "Sign in", exact: true })).toBeVisible();
    expect(
      feedback.requests.filter((request) => request.path === "/__tnl/team/logout"),
    ).toHaveLength(1);
  });
}
