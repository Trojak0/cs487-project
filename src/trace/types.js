// The Evidence contract: what the normalizer (stage 6) hands to every later stage.
// Judges, the claims-vs-observed comparison and the evaluation harness all read this and nothing else,
// so changing a field here means telling whoever consumes it. Plain JSDoc, nothing to import at runtime.
//
// Evidence is JSON-safe (plain arrays, no Sets or Maps), so it can be written to disk and read back unchanged.

/**
 * Where an event came from.
 *   'lifecycle:<package>:<event>'  an install script, e.g. 'lifecycle:left-pad:postinstall' (dependencies included)
 *   'exercise:<package>'           the stage 4 exercise run: the test program with <package> loaded in it
 *                                  (source 'exercise'; every process in that trace carries it;
 *                                  'exercise:unknown' if the caller did not name the package)
 *   'lifecycle:unknown'            an install script whose package could not be identified (treated as suspicious)
 *   'npm'                          npm's own behavior (only present when the trace was wider than scripts-only)
 * @typedef {string} Origin
 */

/**
 * @typedef {Object} ProcessRecord
 * @property {number} pid
 * @property {number|null} ppid
 * @property {Origin} origin
 * @property {string|null} exe          path of the program that was exec'd
 * @property {string[]|null} argv       null if the argument list was cut off by the trace limit
 * @property {number} startMs           milliseconds since the first traced event
 * @property {number|null} exitMs
 * @property {number|null} exitCode
 * @property {string|null} signal
 */

/**
 * One distinct (origin, op, path, outcome), with how many times it happened.
 * @typedef {Object} FileEvent
 * @property {Origin} origin
 * @property {'open'|'read'|'write'|'stat'|'delete'|'rename'|'mkdir'|'symlink'|'link'|'chmod'|'chown'} op
 * @property {string} path
 * @property {string} [to]               destination of a rename / link / symlink
 * @property {'runtime'|'system-config'|'lookup'|'package'|'scratch'|'other'|'unknown'} category  what kind of place this is; 'other' is where interesting behavior lives
 * @property {('credentials'|'persistence')[]} [tags]   present only when a path rule matched
 * @property {boolean} ok               whether the syscall succeeded (a blocked attempt is kept, with ok false)
 * @property {string} [errno]           e.g. 'ENOENT' when ok is false
 * @property {number} count
 * @property {number[]} pids
 * @property {number} firstMs
 */

/**
 * @typedef {Object} NetworkEvent
 * @property {Origin} origin
 * @property {'socket'|'connect'|'bind'|'listen'|'sendto'|'sendmsg'|'sendmmsg'} kind
 * @property {string|null} family       'AF_INET' | 'AF_INET6' | 'AF_UNIX' ...
 * @property {'tcp'|'udp'} [protocol]   IP sockets only
 * @property {string} [type]            socket() events only, e.g. 'SOCK_DGRAM'
 * @property {string|null} address
 * @property {number|null} port
 * @property {string} [path]            unix sockets only
 * @property {boolean} ok               EINPROGRESS counts as ok (the attempt was made)
 * @property {string} [errno]
 * @property {number} count
 * @property {number[]} pids
 * @property {number} firstMs
 */

/**
 * A DNS query decoded from a send payload. The name is attacker-controlled text and is already escaped.
 * @typedef {Object} DnsEvent
 * @property {Origin} origin
 * @property {string} name
 * @property {string|null} qtype        'A' | 'AAAA' | 'TXT' ... or null if the payload ended before it
 * @property {string|null} resolver     'address:port'
 * @property {boolean} ok
 * @property {boolean} [truncated]      the name was cut off by the trace's 256-byte string limit
 * @property {number} count
 * @property {number[]} pids
 * @property {number} firstMs
 */

/**
 * @typedef {Object} Evidence
 * @property {'install'|'exercise'} source   which run this trace came from
 * @property {'scripts'|'all'|null} traceScope   how it was collected; 'all' includes npm itself and attributes only the top package's scripts
 * @property {ProcessRecord[]} processes
 * @property {FileEvent[]} files
 * @property {NetworkEvent[]} network
 * @property {DnsEvent[]} dns
 * @property {{ rawLines: number, unparsedLines: number, unparsedSamples: string[], parsedEvents: number, threadsFolded: number, execFailures: number }} stats
 *           Trace health. Unparsed lines mean the evidence may be incomplete.
 */

/**
 * The same shapes as runtime data, so a test can hold the code to this contract.
 * required: always present (may be null). optional: present only in some cases. Keep in sync with the typedefs above.
 */
export const EVIDENCE_SHAPE = {
  top: ['source', 'traceScope', 'processes', 'files', 'network', 'dns', 'stats'],
  process: { required: ['pid', 'ppid', 'origin', 'exe', 'argv', 'startMs', 'exitMs', 'exitCode', 'signal'], optional: [] },
  file: { required: ['origin', 'op', 'path', 'category', 'ok', 'count', 'pids', 'firstMs'], optional: ['to', 'tags', 'errno'] },
  network: { required: ['origin', 'kind', 'family', 'address', 'port', 'ok', 'count', 'pids', 'firstMs'], optional: ['protocol', 'type', 'path', 'errno'] },
  dns: { required: ['origin', 'name', 'qtype', 'resolver', 'ok', 'count', 'pids', 'firstMs'], optional: ['truncated'] },
  stats: ['rawLines', 'unparsedLines', 'unparsedSamples', 'parsedEvents', 'threadsFolded', 'execFailures'],
};
