/**
 * Tamper-proof provenance brand for board views (Auditor r3-L5).
 *
 * `renderBoardPrompt` renders operator-origin nodes (hints, goals) as trusted
 * context. A caller could otherwise hand-build a view with a forged
 * operator_human / trusted hint carrying arbitrary text and render it as
 * trusted. We cannot rely on an object property (it is forgeable and does not
 * survive structuredClone), so membership is tracked in a module-private
 * WeakSet keyed on object identity: only the exact object returned by
 * InvestigationBoard.read() is branded, and a hand-built or cloned object is
 * not. The set holds weak references, so branded views are still GC'd.
 */
const BRANDED = new WeakSet<object>();

/** Brand the exact view object board.read() returns. Returns the same object. */
export function brandBoardView<T extends object>(view: T): T {
  BRANDED.add(view);
  return view;
}

/** True only for an object previously branded by brandBoardView (identity match). */
export function isBrandedBoardView(view: unknown): boolean {
  return typeof view === 'object' && view !== null && BRANDED.has(view as object);
}
