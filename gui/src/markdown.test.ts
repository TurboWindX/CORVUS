import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Markdown } from "./Markdown";
import { safeHttpUrl } from "./api";

function renderMd(text: string): string {
  return renderToStaticMarkup(createElement(Markdown, { text }));
}

describe("Markdown renderer", () => {
  it("renders headings, lists, tables, horizontal rules, and fenced code blocks", () => {
    const md = [
      "# Summary",
      "---",
      "- first item with **bold** and *italic*",
      "  - nested `code`",
      "",
      "| Host | Port |",
      "| --- | --- |",
      "| 10.0.0.5 | 445 |",
      "",
      "```",
      "whoami /all",
      "```",
    ].join("\n");

    const html = renderMd(md);
    expect(html).toContain('<div class="md-h md-h1">Summary</div>');
    expect(html).toContain("<hr/>");
    expect(html).toContain("<strong>bold</strong>");
    expect(html).toContain("<em>italic</em>");
    expect(html).toContain("<code>code</code>");
    expect(html).toContain("<table>");
    expect(html).toContain("<th>Host</th>");
    expect(html).toContain("<td>10.0.0.5</td>");
    expect(html).toContain("<pre>whoami /all</pre>");
  });

  it("escapes raw HTML so target-derived text is never interpreted as markup", () => {
    const html = renderMd('<script>alert(1)</script> and <img src=x onerror="alert(2)">');
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(2)&quot;&gt;");
  });

  it("never renders clickable anchor tags for markdown links or javascript URLs", () => {
    const html = renderMd("See [click](javascript:alert(1)) and [docs](https://example.com/a)");
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("href=");
    expect(html).toContain("click");
    expect(html).toContain("javascript:alert");
    expect(html).toContain("(https://example.com/a)");
  });
});

describe("safeHttpUrl", () => {
  it("allows http and https URLs and rejects unsafe or malformed schemes", () => {
    expect(safeHttpUrl("https://nvd.nist.gov/vuln/detail/CVE-2026-0001")).toBe(
      "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
    );
    expect(safeHttpUrl("http://127.0.0.1:8787/test")).toBe("http://127.0.0.1:8787/test");
    expect(safeHttpUrl("javascript:alert(1)")).toBeNull();
    expect(safeHttpUrl("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(safeHttpUrl("vbscript:msgbox(1)")).toBeNull();
    expect(safeHttpUrl("file:///etc/passwd")).toBeNull();
    expect(safeHttpUrl("not a url")).toBeNull();
    expect(safeHttpUrl("")).toBeNull();
    expect(safeHttpUrl(null)).toBeNull();
  });
});
