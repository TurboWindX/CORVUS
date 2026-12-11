import { describe, expect, it } from "vitest";
import { emptySought, summarizeStep } from "./plansummary";

describe("summarizeStep", () => {
  it("never summarises a came_back_empty result as a clean success", () => {
    const s = summarizeStep("kerberoast", { hashes_found: 0, came_back_empty: "service hashes" }, "done");
    expect(s.cameBackEmpty).toBe("service hashes");
    expect(s.isCleanSuccess).toBe(false);
    expect(s.text).toContain("came back empty");
    expect(s.text).toContain("service hashes");
    expect(emptySought({ came_back_empty: true })).toBe("results");
  });

  it("summarises gettgt results", () => {
    const ok = summarizeStep("gettgt", { account: "alice@corp.example", ticket_stored: true });
    expect(ok.isCleanSuccess).toBe(true);
    expect(ok.text).toBe("alice@corp.example · TGT stored in depot");

    const fail = summarizeStep("gettgt", { account: "alice@corp.example", ticket_stored: false, error: "KDC_ERR_PREAUTH_FAILED" });
    expect(fail.isCleanSuccess).toBe(false);
    expect(fail.text).toContain("no ticket stored");
    expect(fail.text).toContain("KDC_ERR_PREAUTH_FAILED");
  });

  it("summarises nxc_reads including secrets_found 0 next to non-empty metadata", () => {
    const pre2kZero = summarizeStep("nxc_reads", {
      module: "pre2k",
      metadata: { precreated: ["OLDWS01$", "OLDWS02$"], tgt_accounts: [], count: 2, tgt_count: 0, error: null },
      secrets_found: 0,
    });
    expect(pre2kZero.isCleanSuccess).toBe(true);
    expect(pre2kZero.text).toContain("2 pre-created (OLDWS01$, OLDWS02$)");
    expect(pre2kZero.text).toContain("0 TGT");
    expect(pre2kZero.text).toContain("0 secrets stored");

    const webdav = summarizeStep("nxc_reads", {
      module: "webdav",
      metadata: { enabled: true, hosts: ["10.0.0.12"], count: 1, error: null },
      secrets_found: 0,
    });
    expect(webdav.text).toBe("webdav · WebClient enabled on 10.0.0.12");

    const timeroast = summarizeStep("nxc_reads", {
      module: "timeroast",
      metadata: { started: true, rids: [1001, 1002], count: 2, error: null },
      secrets_found: 2,
    });
    expect(timeroast.text).toBe("timeroast · 2 RIDs · 2 hashes stored");
  });

  it("summarises addcomputer, coerce, cert_auth and mssql", () => {
    expect(
      summarizeStep("addcomputer", { operation: "add", added: true, computer: "EVIL$", password_stored: true, left_in_domain: true }).text,
    ).toBe("added EVIL$ · password in depot · left in domain");

    expect(
      summarizeStep("coerce", { victim: "10.0.0.10", listener: "10.0.0.5", method: "All", exploited: 1, vulnerable: ["Petitpotam"] }).text,
    ).toBe("10.0.0.10 → 10.0.0.5 (All) · exploited 1 · vulnerable: Petitpotam");

    expect(
      summarizeStep("cert_auth", { account: "admin@corp.example", hash_stored: true, ticket_stored: true }).text,
    ).toBe("admin@corp.example · NT hash stored · TGT stored");

    const sql = summarizeStep("mssql", { operation: "exec", ran: true, output: "sa\n", output_bytes: 3 });
    expect(sql.text).toBe("exec: ran (3 B)");
    expect(sql.targetOutput).toBe("sa\n");
  });
});
