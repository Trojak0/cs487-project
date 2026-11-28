// Harmless: appends this script's name to $TASTER_PACK_MARKER, only if the test set it.
const { appendFileSync } = require('node:fs');
const path = process.env.TASTER_PACK_MARKER;
if (path) appendFileSync(path, `${process.argv[2]}\n`);
