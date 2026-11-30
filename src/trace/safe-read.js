// RT-10: the one way the host reads a file that a package could have replaced.
//
// The install scripts run with a writable scratch tree (the trace directory, the installed packages), and they can
// create symlinks and FIFOs in it. A plain readFileSync follows a symlink (so a host file becomes "evidence" or "a
// manifest") and blocks forever on a FIFO (a hang is a denial of analysis); on /dev/zero it never ends and takes
// the process down. This reader opens the path without following a symlink and without blocking, checks that what
// it opened is a regular file, and stops at a size cap. It is the same defence src/exercise/files.js applies to the
// exercise run's trace (RT-3), made reusable for the install side.
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';

/** Large enough for any real strace log (tens of MB), small enough that a lie cannot exhaust memory. */
export const DEFAULT_MAX_BYTES = 256 * 1024 * 1024;

const refused = (what) => Object.assign(new Error(what), { code: 'ETASTER_REFUSED' });

/**
 * Read a regular file as UTF-8 text.
 * Throws ENOENT (and other ordinary errors) unchanged, so callers keep their "missing" handling; throws an error
 * with code ETASTER_REFUSED for a symlink, a FIFO, a device, a directory or a file over the cap. The message never
 * contains the path (it is package-controlled text).
 * @param {string} path
 * @param {{ maxBytes?: number }} [opts]
 */
export function readRegularFile(path, { maxBytes = DEFAULT_MAX_BYTES } = {}) {
  let fd;
  try {
    // O_NOFOLLOW: a symlink fails with ELOOP. O_NONBLOCK: opening a FIFO would otherwise wait for a writer.
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (e) {
    if (e.code === 'ELOOP') throw refused('is a symbolic link, not a regular file');
    throw e;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw refused('is not a regular file');
    if (st.size > maxBytes) throw refused(`is too large (over ${maxBytes} bytes)`);
    // A file can grow while we read it (a process that outlived the install): count what we really read.
    const chunks = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(1 << 20);
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) throw refused(`is too large (over ${maxBytes} bytes)`);
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    closeSync(fd);
  }
}
