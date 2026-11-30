// "Is this string safe to use as a package directory name under node_modules?"
//
// Package names come from the package's own package.json, so they are attacker text. This is NOT npm's
// publish rule (which forbids uppercase for new packages); it is a path-safety rule that also accepts the
// legacy uppercase names still on the registry (JSONStream, Base64), because rejecting those made callers
// silently fall back to the wrong directory.
//
// Shape: `name` or `@scope/name`; each part is 1+ chars of [A-Za-z0-9-._~], never starting with '.' or '_'
// (so '.', '..' and hidden/special entries are out), no other separators, 214 chars at most (npm's limit).
const PART = '[A-Za-z0-9~-][A-Za-z0-9._~-]*';
const NAME = new RegExp(`^(?:@${PART}/)?${PART}$`);
const RESERVED = new Set(['node_modules', 'favicon.ico']); // npm refuses these names too

/** @param {unknown} name */
export function isPackageName(name) {
  return typeof name === 'string' && name.length <= 214 && NAME.test(name) && !RESERVED.has(name);
}
