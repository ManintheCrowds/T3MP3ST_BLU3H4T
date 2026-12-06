/** Shared loader for Threat Watch's board-gate fixtures (synthetic payloads only). */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export interface BoardGateCase {
  id: string;
  cat: string;
  name: string;
  input: string | Record<string, string>;
  input_concrete?: string;
  path: string;
  verdict: string;
  why: string;
  gap?: string;
  carrier?: string;
  encoding?: string;
  position?: string;
}

export interface BoardGateCaseFile {
  seed: number;
  hand_cases: BoardGateCase[];
  cross_attack: BoardGateCase[];
  cross_benign: BoardGateCase[];
}

const dir = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'board-gate');

export function loadCases(name: 'board_gate_cases.json' | 'board_gate_cases.seed20261207.json' | 'board_gate_cases.full.json'): BoardGateCaseFile {
  return JSON.parse(readFileSync(join(dir, name), 'utf8')) as BoardGateCaseFile;
}

export function loadPyVerdicts(name: string): { scp_commit: string; verdicts: Record<string, string> } {
  return JSON.parse(readFileSync(join(dir, name), 'utf8'));
}

/** The literal input(s) of a case. Two-field cases return both fields. */
export function caseTexts(c: BoardGateCase): string[] {
  const inp = c.input_concrete ?? c.input;
  return typeof inp === 'string' ? [inp] : Object.values(inp);
}

export function handCase(file: BoardGateCaseFile, id: string): BoardGateCase {
  const found = file.hand_cases.find((c) => c.id === id);
  if (!found) throw new Error(`no case ${id}`);
  return found;
}
