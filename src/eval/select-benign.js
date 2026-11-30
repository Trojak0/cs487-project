// The benign draw. Reads only the frozen candidates file (datasets/benign-candidates.json), so it is repeatable.
//
// Two parts, on purpose. Packages that declare an install script are a CENSUS: there are only 17 of them among the
// popular names, they are exactly where a false positive is most likely, and drawing 15 of 17 would pretend to a
// randomness it does not have. The rest are a seeded draw of `plain` packages. A draw that cannot be filled is an
// error, never a quietly smaller sample.
import { rng } from './select.js';

export const ALGORITHM = 'select-benign-v1';
const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

const row = (c, subtype) => ({
  id: `npm:${c.name}@${c.version}`, ecosystem: 'npm', label: 'benign', subtype,
  name: c.name, version: c.version, integrity: c.integrity, declaresInstallScript: c.declaresInstallScript, source: 'npm-popular',
});

/**
 * @param {{version:number, candidates:Object[]}} file  the parsed benign-candidates.json
 * @param {{seed:string, plain:number}} o
 */
export function selectBenign(file, { seed, plain }) {
  if (file?.version !== 1) throw new Error(`candidates file version ${String(file?.version)} is not supported (expected 1)`);
  if (file.candidates.some((c) => c.status === 'error')) throw new Error('the candidates file holds an error entry; it should never have been written, resolve again');
  const ok = file.candidates.filter((c) => c.status === 'ok');
  const census = ok.filter((c) => c.declaresInstallScript).sort(byName);
  const pool = ok.filter((c) => !c.declaresInstallScript).sort(byName);
  if (pool.length < plain) throw new Error(`only ${pool.length} packages without an install script, asked for ${plain}`);
  const random = rng(seed);
  const picked = [];
  // Partial Fisher-Yates over a sorted copy: the first `plain` slots end up a uniform random choice.
  for (let i = 0; i < plain; i++) {
    const j = i + Math.floor(random() * (pool.length - i));
    [pool[i], pool[j]] = [pool[j], pool[i]];
    picked.push(pool[i]);
  }
  return [...census.map((c) => row(c, 'popular_install_script')), ...picked.map((c) => row(c, 'popular_no_script'))];
}

/** The draw file. `datasetCommit` holds the names hash: eval:run compares that slot, so a run is tied to this exact list. */
export function buildBenignDraw(file, { seed, plain }) {
  const samples = selectBenign(file, { seed, plain });
  return {
    algorithm: ALGORITHM,
    source: file.registry,
    datasetCommit: file.namesSha256,
    candidatesResolvedAt: file.resolvedAt,
    seed,
    quotas: { popular_install_script: samples.filter((s) => s.declaresInstallScript).length, popular_no_script: plain },
    samples,
  };
}
