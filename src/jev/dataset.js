// The Jev training table: the small, committed file (datasets/jev-rows.json) that training and evaluation read.
//
// exportTable() builds it from the two results.json files an eval run leaves on the VM (one per half); loadTable()
// reads it back for training. Both are strict on purpose. A row whose feature names are shifted by one column would
// train a model whose weights multiply the wrong things and nothing would look wrong, so a mismatch stops the
// load and names the row (CLAUDE.md principle 4: fail loud).
//
// Nothing a package wrote reaches this file. A row carries the dataset id (checked against a strict name@version
// pattern), enumerated outcomes, and numbers; the free text in a results row (reasons[].why, errors, subtype, name)
// stays in results.json, because this file is read by tooling and grows into a training set (principle 5).
import { blamesSample } from '../eval/report.js';
import { FEATURE_NAMES, FEATURE_VERSION, vectorFromNamed } from './features.js';

export const TABLE_VERSION = 1;
const RESULTS_VERSION = 2;
const LABELS = ['malicious', 'benign'];
const OUTCOMES = ['BLOCKED', 'REVIEW', 'PASS'];                 // a row that ran; FAILED rows have no features
const CATEGORIES = ['detected', 'flagged', 'missed'];
const DECISIONS = ['ALLOW', 'BLOCK', 'MANUAL_REVIEW'];
// Older packages can have capitals (JSONStream); nothing else a name or version can hold is allowed through.
const ID = /^npm:(@[A-Za-z0-9._~-]+\/)?[A-Za-z0-9._~-]+@[A-Za-z0-9._+-]+$/;
const FLAG = new Set(['BLOCKED', 'REVIEW']);

const fail = (id, msg) => { throw new Error(`jev dataset: row ${JSON.stringify(id)}: ${msg}`); };
const isNum = (v) => typeof v === 'number' && Number.isFinite(v);

function checkId(id) {
  if (typeof id !== 'string' || !ID.test(id)) throw new Error(`jev dataset: id ${JSON.stringify(String(id).slice(0, 80))} is not a plain npm:name@version`);
}

/** Validate one feature object against the feature set, naming the row on failure. */
function checkFeatures(id, features) {
  if (!features || typeof features !== 'object') fail(id, 'features is not an object');
  try { vectorFromNamed(features); } catch (e) { fail(id, `feature names do not match: ${e.message}`); }
  for (const n of FEATURE_NAMES) if (!isNum(features[n])) fail(id, `feature ${n} is not a finite number`);
}

function checkDoc(slot, d, label) {
  if (!d || typeof d !== 'object') throw new Error(`jev dataset: the ${slot} results are missing or not a results.json`);
  if (d.version !== RESULTS_VERSION) throw new Error(`jev dataset: the ${slot} results have version ${String(d.version)}, expected ${RESULTS_VERSION}`);
  if (d.arm !== 'no-llm') throw new Error(`jev dataset: the ${slot} results are from the ${String(d.arm)} arm; training uses the no-llm arm only (the model arm repeats the same rows)`);
  if (d.featureVersion !== FEATURE_VERSION) throw new Error(`jev dataset: the ${slot} results used feature set ${String(d.featureVersion)}, now ${FEATURE_VERSION}`);
  if (!d.tool || typeof d.tool.commit !== 'string') throw new Error(`jev dataset: the ${slot} results do not say which tool commit made them`);
  if (d.tool.dirty !== false) throw new Error(`jev dataset: the ${slot} results were made by an uncommitted (dirty) tool; such rows are not citable`);
  if (!Array.isArray(d.rows)) throw new Error(`jev dataset: the ${slot} results: rows is not a list`);
  for (const r of d.rows) {
    checkId(r?.id);
    if (r.label !== label) fail(r.id, `has label ${JSON.stringify(r.label)} but is in the ${slot} half (expected ${label})`);
  }
}

function why(r) {
  return r.category === 'could-not-run' ? 'could not run: there is no behavior to learn from' : 'no feature vector in the results row';
}

function exportRow(r) {
  const j = r.jev;
  if (j.featureVersion !== FEATURE_VERSION) fail(r.id, `was made with feature set ${String(j.featureVersion)}, now ${FEATURE_VERSION}`);
  checkFeatures(r.id, j.features);
  if (!OUTCOMES.includes(r.outcome)) fail(r.id, `has outcome ${JSON.stringify(r.outcome)}, expected one of ${OUTCOMES.join(', ')}`);
  if (!CATEGORIES.includes(r.category)) fail(r.id, `has category ${JSON.stringify(r.category)}`);
  const res = j.result;
  let placeholder = null;
  if (res) {
    if (!DECISIONS.includes(res.decision)) fail(r.id, `has decision ${JSON.stringify(res.decision)}, expected one of ${DECISIONS.join(', ')}`);
    if (res.pMalicious !== null && !isNum(res.pMalicious)) fail(r.id, 'pMalicious is not a finite number');
    placeholder = { decision: res.decision, pMalicious: res.pMalicious, advisory: res.advisory !== false };
  }
  const reasons = Array.isArray(r.reasons) ? r.reasons : [];
  return {
    id: r.id, label: r.label, outcome: r.outcome, category: r.category,
    blamed: reasons.some((x) => FLAG.has(x?.outcome) && blamesSample(x, r)),
    rulesVerdict: typeof j.rulesVerdict === 'string' ? j.rulesVerdict : null,
    missing: Array.isArray(j.missing) ? j.missing.map(String) : [],
    features: Object.fromEntries(FEATURE_NAMES.map((n) => [n, j.features[n]])),
    placeholder,
  };
}

/**
 * @param {{ malicious: object, benign: object }} a  the two parsed results.json files (no-llm arm, version 2)
 * @returns the table that is written to datasets/jev-rows.json
 */
export function exportTable({ malicious, benign }) {
  checkDoc('malicious', malicious, 'malicious');
  checkDoc('benign', benign, 'benign');
  const seen = new Set();
  const rows = [];
  const excluded = [];
  for (const d of [malicious, benign]) {
    for (const r of d.rows) {
      if (seen.has(r.id)) fail(r.id, 'is repeated (ids must be unique across both halves)');
      seen.add(r.id);
      if (r.jev && r.category !== 'could-not-run') rows.push(exportRow(r));
      else excluded.push({ id: r.id, label: r.label, category: r.category === 'could-not-run' ? 'could-not-run' : String(r.category), why: why(r) });
    }
  }
  const byId = (a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  const src = (d) => ({ arm: d.arm, toolCommit: d.tool.commit, seed: d.draw?.seed ?? null, datasetCommit: d.draw?.datasetCommit ?? null });
  const warnings = [];
  if (malicious.tool.commit !== benign.tool.commit) {
    warnings.push(`the two halves were made by different versions of the tool (${malicious.tool.commit.slice(0, 10)} and ${benign.tool.commit.slice(0, 10)})`);
  }
  return {
    version: TABLE_VERSION, featureVersion: FEATURE_VERSION,
    sources: { malicious: src(malicious), benign: src(benign) },
    warnings,
    rows: rows.sort(byId),
    excluded: excluded.sort(byId),
  };
}

/**
 * Read a table back for training. Every row is re-validated: the committed file is data like any other.
 * @returns {{ featureNames: string[], rows: { id: string, label: string, y: 0|1, x: number[], outcome: string, category: string,
 *             blamed: boolean, rulesVerdict: string|null, missing: string[], placeholder: object|null }[],
 *             excluded: object[], counts: { malicious: number, benign: number, excluded: number }, sources: object, warnings: string[] }}
 */
export function loadTable(t) {
  if (!t || typeof t !== 'object') throw new Error('jev dataset: the table is missing');
  if (t.version !== TABLE_VERSION) throw new Error(`jev dataset: table has version ${String(t.version)}, expected ${TABLE_VERSION}`);
  if (t.featureVersion !== FEATURE_VERSION) throw new Error(`jev dataset: table used feature set ${String(t.featureVersion)}, now ${FEATURE_VERSION}`);
  if (!Array.isArray(t.rows)) throw new Error('jev dataset: table rows is not a list');
  const seen = new Set();
  const rows = t.rows.map((r) => {
    checkId(r?.id);
    if (seen.has(r.id)) fail(r.id, 'is repeated');
    seen.add(r.id);
    if (!LABELS.includes(r.label)) fail(r.id, `has label ${JSON.stringify(r.label)}`);
    if (!OUTCOMES.includes(r.outcome) || !CATEGORIES.includes(r.category)) fail(r.id, 'is not a row that ran (a could-not-run row has no features and cannot be in the table)');
    checkFeatures(r.id, r.features);
    return {
      id: r.id, label: r.label, y: r.label === 'malicious' ? 1 : 0, x: FEATURE_NAMES.map((n) => r.features[n]),
      outcome: r.outcome, category: r.category, blamed: r.blamed === true,
      rulesVerdict: r.rulesVerdict ?? null, missing: Array.isArray(r.missing) ? r.missing : [], placeholder: r.placeholder ?? null,
    };
  });
  const excluded = Array.isArray(t.excluded) ? t.excluded : [];
  return {
    featureNames: [...FEATURE_NAMES], rows, excluded,
    counts: { malicious: rows.filter((r) => r.y === 1).length, benign: rows.filter((r) => r.y === 0).length, excluded: excluded.length },
    sources: t.sources ?? null, warnings: Array.isArray(t.warnings) ? t.warnings : [],
  };
}
