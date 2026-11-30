// One pipeline report (plus what we know about the sample) becomes one EvalRow. Pure: no sandbox, no files, so
// every definition is a unit test. Everything that came from a sample or from the pipeline's own text is
// cleaned and bounded here (the report may hold package-controlled text; this is where it is made safe to store).
import { join } from 'node:path';
import { extractFeatures, FEATURE_VERSION } from '../jev/features.js';
import { cleanText } from './fetch.js';
import { STAGES } from './types.js';

const CATEGORY = { BLOCKED: 'detected', REVIEW: 'flagged', PASS: 'missed', FAILED: 'could-not-run' };
// Same order as combineOutcome's: the worst reason decides.
const RANK = { REVIEW: 1, FAILED: 2, BLOCKED: 3 };
const LABELS = new Set(['malicious', 'benign']);
const MAX_ERROR = 400;

/** The category of a pipeline outcome. An outcome we do not know is could-not-run: never a miss, never a detection. */
export const classifyOutcome = (outcome) => (typeof outcome === 'string' && Object.hasOwn(CATEGORY, outcome) ? CATEGORY[outcome] : 'could-not-run');

const clean = (s) => cleanText(s ?? '');

/**
 * The text of an error that stopped the pipeline. Unlike a short field, this has to keep a whole message: node's
 * "Command failed: <command line>" puts the command first and the tool's own complaint (the useful part) after it,
 * so the command line, which we already know, is dropped before the cap is applied. Newlines become " | ".
 */
function cleanRunError(e) {
  let m = String(e instanceof Error ? e.message : e ?? 'no report and no error');
  if (m.startsWith('Command failed:')) {
    const nl = m.indexOf('\n');
    const rest = nl >= 0 ? m.slice(nl + 1).trim() : '';
    if (rest) m = rest;
  }
  return m.replace(/\r?\n/g, ' | ').replace(/\t/g, ' ').replace(/[\x00-\x1f\x7f]/g, '?'); // buildRow applies the cap
}

/**
 * @param {Object} a
 * @param {Object} a.draw       the sample's row from the draw (id, name, version, label, subtype)
 * @param {Object} [a.fetched]  its fetch record (status, lifecycle, ...); missing is a fetch failure
 * @param {Object|null} [a.report]  checkProject()'s report, null when the pipeline did not produce one
 * @param {Object} [a.jevInputs]    what jevJudge was handed for the sample's package (captured by the runner)
 * @param {Error|string} [a.error]  what was thrown, when there is no report
 * @param {number} a.elapsedMs
 * @returns {import('./types.js').EvalRow}
 */
export function buildRow({ draw, fetched, report, jevInputs, error, elapsedMs }) {
  if (!LABELS.has(draw?.label)) throw new Error(`eval row: label must be malicious or benign (got ${String(draw?.label)})`);
  const reasons = (Array.isArray(report?.reasons) ? report.reasons : []).map((r) => ({ outcome: clean(r?.outcome), stage: clean(r?.stage), package: r?.package == null ? null : clean(r.package), why: clean(r?.why) }));
  const fetchOk = fetched?.status === 'ok';

  let outcome = null, category, errorKind = null, errText = null;
  if (!fetchOk) {
    category = 'could-not-run';
    errorKind = 'fetch';
    errText = fetched ? `${clean(fetched.stage)}: ${clean(fetched.reason)}` : 'no fetch record';
  } else if (!report) {
    category = 'could-not-run';
    errorKind = 'run';
    errText = cleanRunError(error);
  } else {
    outcome = typeof report.outcome === 'string' ? report.outcome : null;
    category = classifyOutcome(report.outcome);
    if (category === 'could-not-run') {
      errorKind = 'pipeline';
      const failed = reasons.filter((r) => r.outcome === 'FAILED');
      errText = failed.length ? failed.map((r) => `${r.stage}: ${r.why}`).join('; ') : `unknown outcome: ${clean(report.outcome)}`;
    }
  }

  const worst = reasons.reduce((w, r) => ((RANK[r.outcome] ?? 0) > (RANK[w?.outcome] ?? 0) ? r : w), null);
  const byStage = Object.fromEntries(STAGES.map((s) => {
    const o = reasons.filter((r) => r.stage === s && (r.outcome === 'BLOCKED' || r.outcome === 'REVIEW')).map((r) => r.outcome);
    return [s, o.includes('BLOCKED') ? 'BLOCKED' : o.includes('REVIEW') ? 'REVIEW' : null];
  }));

  let jev = null;
  if (jevInputs) {
    const fx = extractFeatures(jevInputs);
    const j = (Array.isArray(report?.packages) ? report.packages : []).find((p) => p?.name === 'sample')?.jev;
    jev = {
      featureVersion: FEATURE_VERSION,
      features: fx.byName,
      missing: fx.missing,
      rulesVerdict: jevInputs.rulesVerdict?.verdict ?? null,
      result: j ? { decision: String(j.decision), pMalicious: Number.isFinite(j.pMalicious) ? j.pMalicious : null, advisory: j.advisory !== false } : null,
    };
  }

  const lc = fetched?.lifecycle;
  return {
    id: clean(draw.id), name: clean(draw.name), version: clean(draw.version), label: draw.label, subtype: clean(draw.subtype),
    declaresInstallScript: fetchOk && lc && typeof lc === 'object' ? Object.values(lc).some(Boolean) : null,
    outcome, category,
    decidedBy: category === 'missed' ? null : worst?.stage ?? null,
    byStage, errorKind, error: errText === null ? null : errText.slice(0, MAX_ERROR),
    reasons, jev,
    elapsedMs: Number.isFinite(elapsedMs) && elapsedMs > 0 ? Math.round(elapsedMs) : 0,
    reportPath: report?.workDir ? join(String(report.workDir), 'report.json') : null,
  };
}
