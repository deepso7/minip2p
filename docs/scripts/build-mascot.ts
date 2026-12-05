/**
 * Build the landing-page mascot sprite sheets from public/logo.svg.
 *
 * The logo is pixel art drawn on a 20-unit grid. This rasterises it onto a
 * 10-unit grid, then draws two 3x3 SVG sheets for components/mascot.astro:
 *
 * - `public/mascots/logo-directions.svg`: up-left, up, up-right / left,
 *   center, right / down-left, down, down-right
 * - `public/mascots/logo-reactions.svg`: blink, heart, sparkle / surprised,
 *   wink, bashful / sleepy, dizzy, delighted
 *
 * Directions move the pupil inside the eye and nudge the head one pixel toward
 * the pointer; reactions swap the eye shape and add pixel effects above the
 * head.
 *
 * Run: `bun docs/scripts/build-mascot.ts`
 *
 * @module
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

import { Console, Data, Effect } from "effect";

const ROOT = path.resolve(import.meta.dir, "..");
const PX = 10;
const FILL = "#b96c45";

const X0 = -50;
const Y0 = -110;
const W = 840;
const H = 700;

const EYE = [60, 8] as const;
const HEAD_X = 54;
const HEAD_Y = 20;

/** A set of filled grid cells, keyed `x,y`. */
type Cells = Set<string>;

const key = (x: number, y: number): string => `${x},${y}`;

const coords = (cell: string): readonly [number, number] => {
  const [x = 0, y = 0] = cell.split(",").map(Number);
  return [x, y];
};

type Edge = readonly [x: number, y1: number, y2: number];

const pathEdges = (d: string): Edge[] => {
  const edges: Edge[] = [];
  let x = 0;
  let y = 0;
  let start: readonly [number, number] = [0, 0];
  for (const { groups } of d.matchAll(
    /(?<command>[MHVZ])(?<args>[^MHVZ]*)/gu
  )) {
    const { args = "", command } = groups ?? {};
    const nums = args.trim().split(/\s+/u).filter(Boolean).map(Number);
    const [first = 0, second = 0] = nums;
    if (command === "M") {
      x = first;
      y = second;
      start = [x, y];
    } else if (command === "H") {
      x = first;
    } else if (command === "V") {
      edges.push([x, Math.min(y, first), Math.max(y, first)]);
      y = first;
    } else {
      if (x === start[0] && y !== start[1]) {
        edges.push([x, Math.min(y, start[1]), Math.max(y, start[1])]);
      }
      [x, y] = start;
    }
  }
  return edges;
};

/** Even-odd fill of the logo's single H/V path, sampled at grid-cell centres. */
export const rasterise = (svg: string): Cells => {
  const d = / d="(?<path>[^"]+)"/u.exec(svg)?.groups?.path;
  if (d === undefined) {
    throw new Error("logo.svg has no path data");
  }
  const edges = pathEdges(d);
  const cells: Cells = new Set();
  for (let gy = -3; gy < 51; gy += 1) {
    for (let gx = -3; gx < 77; gx += 1) {
      const cx = gx * PX + PX / 2;
      const cy = gy * PX + PX / 2;
      const crossings = edges.filter(
        ([ex, y1, y2]) => ex > cx && y1 < cy && cy < y2
      ).length;
      if (crossings % 2 === 1) {
        cells.add(key(gx, gy));
      }
    }
  }
  return cells;
};

/** Sets (or clears) the cells marked X in a pattern whose top-left is (ax, ay). */
const stamp = (
  cells: Cells,
  pattern: readonly string[],
  ax: number,
  ay: number,
  on = true
): void => {
  for (const [dy, row] of pattern.entries()) {
    for (const [dx, char] of [...row].entries()) {
      if (char === "X") {
        if (on) {
          cells.add(key(ax + dx, ay + dy));
        } else {
          cells.delete(key(ax + dx, ay + dy));
        }
      }
    }
  }
};

/** Redraws the 4x4 eye: fills it, then cuts the X cells of `holes` back out. */
const eye = (cells: Cells, holes: readonly string[], dx = 0, dy = 0): void => {
  const ex = EYE[0] + dx;
  const ey = EYE[1] + dy;
  stamp(cells, ["XXXX", "XXXX", "XXXX", "XXXX"], ex, ey);
  stamp(cells, holes, ex, ey, false);
};

/** An open eye with a 2x2 pupil at (px, py), each 0..2. */
const pupil = (px: number, py: number): string[] =>
  [0, 1, 2, 3].map((y) =>
    [0, 1, 2, 3]
      .map((x) => (px <= x && x < px + 2 && py <= y && y < py + 2 ? "." : "X"))
      .join("")
  );

const SLIT = ["....", "....", "XXXX", "...."];
const CARET = ["....", ".XX.", "X..X", "...."];
const CROSS = ["X..X", ".XX.", ".XX.", "X..X"];
const WIDE = ["XXXX", "XXXX", "XXXX", "XXXX"];

const HEART = [
  ".XX.XX.",
  "XXXXXXX",
  "XXXXXXX",
  ".XXXXX.",
  "..XXX..",
  "...X...",
];
const PLUS = ["..X..", "..X..", "XXXXX", "..X..", "..X.."];
const DOT = [".X.", "XXX", ".X."];
const BIG_Z = ["XXXXX", "...X.", "..X..", ".X...", "XXXXX"];
const SMALL_Z = ["XXX", ".X.", "XXX"];
const BANG = ["XX", "XX", "XX", "XX", "..", "XX"];
const SLASHES = ["..X..X..X", ".X..X..X.", "X..X..X.."];
const MOUTH = ["XXXXXX", "....XX"];

/** The logo with its head shifted by (dx, dy) cells, still joined to the neck. */
const withHead = (logo: Cells, dx: number, dy: number): Cells => {
  const head = new Set(
    [...logo].filter((cell) => {
      const [x, y] = coords(cell);
      return x >= HEAD_X && y < HEAD_Y;
    })
  );
  const body = new Set([...logo].filter((cell) => !head.has(cell)));
  const seam = [...head].filter((cell) => {
    const [x, y] = coords(cell);
    return [key(x - 1, y), key(x + 1, y), key(x, y - 1), key(x, y + 1)].some(
      (neighbour) => body.has(neighbour)
    );
  });
  const moved = [...head].map((cell) => {
    const [x, y] = coords(cell);
    return key(x + dx, y + dy);
  });
  return new Set([...body, ...seam, ...moved]);
};

const directions = (logo: Cells): Cells[] =>
  [0, 1, 2].flatMap((row) =>
    [0, 1, 2].map((col) => {
      const cells = withHead(logo, col - 1, row - 1);
      eye(cells, pupil(col, row), col - 1, row - 1);
      return cells;
    })
  );

/** A pixel effect: its pattern, top-left cell, and whether it cuts instead of fills. */
type PixelEffect = readonly [
  pattern: readonly string[],
  ax: number,
  ay: number,
  cut?: "cut",
];

interface FrameOptions {
  readonly head?: readonly [number, number];
  readonly mouth?: boolean;
}

const reactions = (logo: Cells): Cells[] => {
  const frame = (
    holes: readonly string[],
    effects: readonly PixelEffect[] = [],
    { head = [0, 0], mouth = false }: FrameOptions = {}
  ): Cells => {
    const cells = withHead(logo, head[0], head[1]);
    eye(cells, holes, head[0], head[1]);
    if (mouth) {
      stamp(cells, MOUTH, 66, 16, false);
    }
    for (const [pattern, ax, ay, cut] of effects) {
      stamp(cells, pattern, ax, ay, cut === undefined);
    }
    return cells;
  };

  return [
    frame(SLIT),
    frame(CARET, [[HEART, 69, -7]]),
    frame(pupil(1, 0), [
      [PLUS, 70, -8],
      [DOT, 75, -2],
      [DOT, 63, -4],
    ]),
    frame(WIDE, [[BANG, 72, -8]], { mouth: true }),
    frame(CARET, [[DOT, 72, -3]]),
    frame(pupil(1, 2), [[SLASHES, 62, 14, "cut"]], { head: [0, 1] }),
    frame(SLIT, [
      [SMALL_Z, 65, -3],
      [BIG_Z, 70, -9],
    ]),
    frame(CROSS, [
      [DOT, 57, -3],
      [DOT, 65, -6],
      [DOT, 73, -3],
    ]),
    frame(
      CARET,
      [
        [PLUS, 71, -8],
        [HEART, 61, -7],
      ],
      { mouth: true }
    ),
  ];
};

const byNumber = (left: number, right: number): number => left - right;

/** Horizontal runs of filled cells as `<rect>`s. */
const rects = (cells: Cells): string => {
  const points = [...cells].map(coords);
  const out: string[] = [];
  for (const y of [...new Set(points.map(([, py]) => py))].toSorted(byNumber)) {
    const xs = points
      .filter(([, py]) => py === y)
      .map(([px]) => px)
      .toSorted(byNumber);
    let start = xs[0] ?? 0;
    let prev = start;
    for (const x of [...xs.slice(1), undefined]) {
      if (x !== prev + 1) {
        out.push(
          `<rect x="${start * PX}" y="${y * PX}" width="${(prev - start + 1) * PX}" height="${PX}"/>`
        );
        start = x ?? 0;
      }
      prev = x ?? 0;
    }
  }
  return out.join("");
};

const sheet = (frames: readonly Cells[]): string => {
  const groups = frames
    .map(
      (cells, index) =>
        `<g transform="translate(${(index % 3) * W - X0} ${Math.floor(index / 3) * H - Y0})">${rects(cells)}</g>`
    )
    .join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${3 * W} ${3 * H}" preserveAspectRatio="none" shape-rendering="crispEdges" fill="${FILL}">${groups}</svg>\n`;
};

/** Reading the logo or writing a sheet failed. */
class MascotError extends Data.TaggedError("MascotError")<{
  readonly message: string;
}> {}

const io = <A>(label: string, run: () => A): Effect.Effect<A, MascotError> =>
  Effect.try({
    catch: (cause) =>
      new MascotError({
        message: `${label}: ${cause instanceof Error ? cause.message : String(cause)}`,
      }),
    try: run,
  });

const build: Effect.Effect<void, MascotError> = Effect.gen(function* main() {
  const logoFile = path.join(ROOT, "public/logo.svg");
  const logo = yield* io(logoFile, () =>
    rasterise(readFileSync(logoFile, "utf-8"))
  );
  const out = path.join(ROOT, "public/mascots");
  yield* io(out, () => {
    mkdirSync(out, { recursive: true });
    writeFileSync(
      path.join(out, "logo-directions.svg"),
      sheet(directions(logo))
    );
    writeFileSync(path.join(out, "logo-reactions.svg"), sheet(reactions(logo)));
  });
  yield* Console.log(
    `wrote ${out}/logo-{directions,reactions}.svg (${W}x${H} cells)`
  );
});

if (import.meta.main) {
  await Effect.runPromise(build);
}
