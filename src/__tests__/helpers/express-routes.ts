/**
 * Recursive route enumeration for the live Express router.
 *
 * The runtime board-gate coverage check must see EVERY write route, including
 * ones mounted on a sub-router via app.use(router), nested routers, and
 * path-prefixed mounts (app.use('/prefix', router)). A flat read of
 * app._router.stack misses those, which would let an ungated write route hide
 * behind a mount and escape the coverage net (TW r4-S2 / Auditor r4-M2).
 *
 * This walks the layer tree, reconstructing the full path from each mounted
 * router's mount prefix (parsed from its Express 4 path-to-regexp layer).
 */

export interface EnumeratedRoute {
  method: string;
  path: string;
  handles: unknown[];
}

/* eslint-disable @typescript-eslint/no-explicit-any */

/** Reconstruct a router mount prefix from an Express 4 layer regexp. '' means mounted at root. */
function mountPrefix(layer: any): string {
  const re = layer.regexp;
  if (!re || re.fast_slash) return '';
  // Prefer the parsed keys when the mount path carries params; otherwise parse the source.
  // Express 4 source looks like: ^\/prefix\/?(?=\/|$)  (case-insensitive).
  const src: string = re.source;
  const m = src.match(/^\^\\\/(.*)\\\/\?\(\?=\\\/\|\$\)/);
  if (!m) return '';
  // Un-escape path-to-regexp escaping, and turn param capture groups back into :param tokens.
  let seg = m[1]
    .replace(/\\(.)/g, '$1') // \/ -> /, \. -> . etc.
    .replace(/\(\?:\[\^\/\]\+\?\)/g, ':param'); // a param capture becomes a placeholder
  if (!seg.startsWith('/')) seg = '/' + seg;
  return seg;
}

function walk(stack: any[], prefix: string, out: EnumeratedRoute[]): void {
  for (const layer of stack) {
    if (layer.route) {
      const routePath: string = layer.route.path;
      const full = (prefix + routePath).replace(/\/{2,}/g, '/') || '/';
      const methods = Object.keys(layer.route.methods).filter((x) => layer.route.methods[x]);
      const handles = layer.route.stack.map((h: any) => h.handle);
      for (const method of methods) {
        out.push({ method: method.toUpperCase(), path: full, handles });
      }
    } else if (layer.name === 'router' && layer.handle && Array.isArray(layer.handle.stack)) {
      // A mounted sub-router: recurse with its mount prefix appended.
      walk(layer.handle.stack, prefix + mountPrefix(layer), out);
    }
  }
}

/** Enumerate every route on an Express app or router, recursing into mounted sub-routers. */
export function enumerateRoutes(app: any): EnumeratedRoute[] {
  const stack: any[] | undefined = app?._router?.stack ?? app?.stack;
  if (!Array.isArray(stack)) return [];
  const out: EnumeratedRoute[] = [];
  walk(stack, '', out);
  return out;
}
