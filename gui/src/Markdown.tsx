import { ReactNode } from "react";

/**
 * A small Markdown subset for the assistant's answers: headings, lists, tables, code,
 * bold, italic. Everything ends up as React text nodes, so nothing in an answer is ever
 * interpreted as HTML (answers can quote text that came from a target). Links are shown
 * as text with their address beside it and are not clickable, for the same reason.
 */

function inline(text: string, key = "i"): ReactNode[] {
  const out: ReactNode[] = [];
  const pattern = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(\*[^*\s][^*\n]*\*)|(\[[^\]\n]+\]\([^)\s]+\))/g;
  let last = 0;
  let n = 0;
  for (const match of text.matchAll(pattern)) {
    const at = match.index ?? 0;
    if (at > last) out.push(text.slice(last, at));
    const token = match[0];
    const id = `${key}.${n++}`;
    if (match[1]) out.push(<code key={id}>{token.slice(1, -1)}</code>);
    else if (match[2]) out.push(<strong key={id}>{inline(token.slice(2, -2), id)}</strong>);
    else if (match[3]) out.push(<em key={id}>{inline(token.slice(1, -1), id)}</em>);
    else {
      const cut = token.indexOf("](");
      out.push(
        <span key={id}>
          {token.slice(1, cut)} <span className="muted">({token.slice(cut + 2, -1)})</span>
        </span>,
      );
    }
    last = at + token.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const LIST = /^(\s*)([-*+]|\d{1,3}[.)])\s+(.*)$/;
const HEADING = /^(#{1,4})\s+(.*)$/;
const RULE = /^\s*(-{3,}|\*{3,})\s*$/;
const TABLE_RULE = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;

const cells = (line: string) =>
  line
    .trim()
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split("|")
    .map((cell) => cell.trim());

export function Markdown({ text }: { text: string }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const key = `b${i}`;
    if (line.trim().startsWith("```")) {
      const body: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) body.push(lines[i++]);
      i += 1; // the closing fence, if there is one
      blocks.push(<pre key={key}>{body.join("\n")}</pre>);
    } else if (!line.trim()) {
      i += 1;
    } else if (RULE.test(line)) {
      blocks.push(<hr key={key} />);
      i += 1;
    } else if (HEADING.test(line)) {
      const [, marks, title] = line.match(HEADING) as RegExpMatchArray;
      blocks.push(
        <div key={key} className={`md-h md-h${marks.length}`}>
          {inline(title, key)}
        </div>,
      );
      i += 1;
    } else if (line.includes("|") && i + 1 < lines.length && TABLE_RULE.test(lines[i + 1]) && lines[i + 1].includes("-")) {
      const head = cells(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) rows.push(cells(lines[i++]));
      blocks.push(
        <div key={key} className="md-table">
          <table>
            <thead>
              <tr>
                {head.map((cell, n) => (
                  <th key={n}>{inline(cell, `${key}h${n}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, r) => (
                <tr key={r}>
                  {head.map((_, n) => (
                    <td key={n}>{inline(row[n] ?? "", `${key}r${r}c${n}`)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
    } else if (LIST.test(line)) {
      const items: { depth: number; mark: string; body: string }[] = [];
      while (i < lines.length) {
        const found = lines[i].match(LIST);
        if (found) items.push({ depth: Math.min(4, Math.floor(found[1].length / 2)), mark: found[2], body: found[3] });
        else if (lines[i].trim() && /^\s+/.test(lines[i]) && items.length) items[items.length - 1].body += ` ${lines[i].trim()}`;
        else break;
        i += 1;
      }
      blocks.push(
        <div key={key} className="md-list">
          {items.map((item, n) => (
            <div key={n} className="md-item" style={{ marginLeft: item.depth * 18 }}>
              <span className="md-mark">{/\d/.test(item.mark) ? item.mark : "•"}</span>
              <span>{inline(item.body, `${key}l${n}`)}</span>
            </div>
          ))}
        </div>,
      );
    } else {
      const body: string[] = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !lines[i].trim().startsWith("```") &&
        !HEADING.test(lines[i]) &&
        !LIST.test(lines[i]) &&
        !RULE.test(lines[i])
      )
        body.push(lines[i++]);
      blocks.push(
        <p key={key} className="md-p">
          {inline(body.join("\n"), key)}
        </p>,
      );
    }
  }
  return <div className="md">{blocks}</div>;
}
