/* The shape of one screenshot, and of the answers the fixtures give. Types only. */

/** One answer: the JSON itself, or a function of the request's URL where the query decides it. */
export type Answer = object | ((url: URL) => object);

/** GET /api<path> -> what the core answers. */
export type Answers = Record<string, Answer>;

export interface Shot {
  /** The picture's name in assets/screenshots/, e.g. "depot.png". */
  file: string;
  /** Its heading on the page of all pictures: the GUI page, then what of it is shown. */
  title: string;
  /** One or two sentences under that heading: what the picture shows. Markdown. */
  caption: string;
  /** The page to open from the rail, by the name written on it ("Workspace" is the one the GUI opens on). */
  view: string;
  /** Playwright selectors clicked in order once the page is open: a section's tab, a node of the graph. */
  steps?: string[];
  /** Selectors that must all be visible before the picture is taken. */
  ready: string[];
  /** The window's height in CSS pixels, for a page longer than the usual 900 whose lower part belongs in the picture. */
  height?: number;
  /** Answers of this picture alone, over those of fixtures.ts: what its page asks for and the others do not. */
  answers?: Answers;
}
