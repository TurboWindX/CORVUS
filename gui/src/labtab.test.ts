import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { LabTab, snapshotAction, syncNote } from "./LabTab";

describe("Lab operator controls", () => {
  it("keeps credentials and actions out of the signed-out view", () => {
    const html = renderToStaticMarkup(createElement(LabTab, { signedIn: false }));
    expect(html).toContain("Sign in as an operator");
    expect(html).not.toContain("<input");
    expect(html).not.toContain("<button");
  });
  it("renders password masking, an explicit probe, and the engagement-specific sync reason", () => {
    const html = renderToStaticMarkup(createElement(LabTab, { signedIn: true, engagementKind: "client" }));
    expect(html).toContain('type="password"');
    expect(html).toContain("Probe certificate");
    expect(html).toContain(syncNote("client"));
    expect(syncNote("lab")).toContain("unavailable");
  });
  it("names the confirmed snapshot and distinguishes a destructive revert", () => {
    const confirm = vi.fn(() => false);
    expect(snapshotAction(" ", false, confirm)).toBeNull();
    expect(confirm).not.toHaveBeenCalled();
    expect(snapshotAction("clean", true, confirm)).toBeNull();
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining("will be lost"));
    confirm.mockReturnValue(true);
    expect(snapshotAction(" clean ", false, confirm)).toEqual({ path: "/lab/snapshots", name: "clean" });
    expect(confirm).toHaveBeenCalledWith("Create snapshot “clean” for the range VMs?");
    expect(snapshotAction("clean", true, confirm)).toEqual({ path: "/lab/snapshots/revert", name: "clean" });
  });
});
