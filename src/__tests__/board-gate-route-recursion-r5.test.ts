import express from 'express';
import type { RequestHandler } from 'express';
import { describe, expect, it } from 'vitest';
import { enumerateRoutes } from '../governance/express-routes.js';

/**
 * Route-coverage recursion (TW r4-S2 / Auditor r4-M2): the runtime coverage spy must recurse into
 * mounted sub-routers so an ungated write route cannot hide behind app.use(router), a nested
 * router, or a path-prefixed mount and escape the coverage net. These tests build a synthetic app
 * and prove enumerateRoutes finds every route, that the old flat read of app._router.stack misses
 * the mounted ones, and that a write route planted on a sub-router shows up as unaccounted.
 */

const noop: RequestHandler = (_req, _res, next) => next();

function buildApp() {
  const app = express();
  app.post('/direct', noop); // route registered directly on the app

  const rootRouter = express.Router();
  rootRouter.put('/sub-root', noop); // app.use(router) with no prefix
  app.use(rootRouter);

  const apiRouter = express.Router();
  apiRouter.post('/widgets', noop); // path-prefixed mount: /api/widgets
  const v2Router = express.Router();
  v2Router.delete('/:id', noop); // nested router: /api/v2/:id
  apiRouter.use('/v2', v2Router);
  app.use('/api', apiRouter);

  return app;
}

// A flat read of the top-level stack, the pre-r5 behaviour, for the regression comparison.
function flatRoutes(app: express.Express): string[] {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const stack = (app as any)._router.stack as Array<any>;
  const out: string[] = [];
  for (const layer of stack) {
    if (!layer.route) continue;
    for (const m of Object.keys(layer.route.methods).filter((x) => layer.route.methods[x])) {
      out.push(`${m.toUpperCase()} ${layer.route.path}`);
    }
  }
  return out;
}

describe('route enumeration recurses into mounted sub-routers', () => {
  it('finds direct, root-mounted, path-prefixed and nested routes with full paths', () => {
    const keys = new Set(enumerateRoutes(buildApp()).map((r) => `${r.method} ${r.path}`));
    expect(keys).toContain('POST /direct');
    expect(keys).toContain('PUT /sub-root');
    expect(keys).toContain('POST /api/widgets');
    expect(keys).toContain('DELETE /api/v2/:id');
  });

  it('the old flat read misses mounted write routes (the gap this closes)', () => {
    const flat = new Set(flatRoutes(buildApp()));
    // The direct route is visible flat, but the mounted ones are not.
    expect(flat).toContain('POST /direct');
    expect(flat.has('POST /api/widgets')).toBe(false);
    expect(flat.has('PUT /sub-root')).toBe(false);
    expect(flat.has('DELETE /api/v2/:id')).toBe(false);
  });

  it('an ungated write route planted on a sub-router shows up as unaccounted', () => {
    // Simulate the coverage safety net (board-gate-runtime-coverage "every live write route is
    // accounted for"): an ungated write route mounted on a sub-router must NOT be silently invisible.
    const app = express();
    const hidden = express.Router();
    hidden.post('/leak', noop); // not in any ROUTE_COVERAGE / EXEMPT_ROUTES registry
    app.use('/internal', hidden);

    const WRITE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
    const declared = new Set<string>(); // empty registries: this route is unclassified
    const exempt = new Set<string>();
    const unaccounted = enumerateRoutes(app)
      .map((r) => `${r.method} ${r.path}`)
      .filter((k) => WRITE.has(k.split(' ')[0]))
      .filter((k) => !declared.has(k) && !exempt.has(k));
    expect(unaccounted).toContain('POST /internal/leak');
  });
});
