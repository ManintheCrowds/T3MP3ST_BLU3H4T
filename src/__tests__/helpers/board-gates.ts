import type { BoardContentGate } from '../../investigation/content-gate.js';

/** A configured test gate that allows everything. Tests that exercise the gate build their own. */
export function allowAllGate(): BoardContentGate {
  return {
    async inspectWrite(write) {
      return { action: 'allow', text: write.text };
    },
    async inspectRead(read) {
      return { action: 'allow', view: read.view };
    },
  };
}
