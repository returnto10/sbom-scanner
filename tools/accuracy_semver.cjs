// Optional cross-check of the transcribed npm prose predicates, not a second SCA.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.join(__dirname, '..');
const read = (file) => fs.readFileSync(path.join(root, file));
const library = process.argv[2] ? path.resolve(process.argv[2]) :
  path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'node_modules', 'semver');
const semver = require(library);
const version = require(path.join(library, 'package.json')).version;
const labels = read('benchmarks/accuracy/prose.json');
const saved = JSON.parse(read('docs/validation/accuracy.json'));
if (crypto.createHash('sha256').update(labels).digest('hex') !== saved.labels.prose.sha256) {
  throw Error('label digest changed');
}
const rows = saved.rows.filter(row => row.group === 'prose' && row.ecosystem === 'npm');
const checks = [];
for (const row of JSON.parse(labels)) {
  if (row.ecosystem !== 'npm') continue;
  if (!semver.validRange(row.basis)) throw Error('invalid transcription');
  for (const expected of ['affected', 'not_affected']) {
    for (const probe of row[expected]) {
      const found = rows.filter(r => r.advisory === row.advisory && r.version === probe &&
                                    r.name === row.name && r.expected === expected);
      if (!semver.valid(probe) || found.length !== 1) throw Error('invalid or missing case');
      const observed = semver.satisfies(probe, row.basis, {includePrerelease: true})
        ? 'affected' : 'not_affected';
      checks.push({advisory: row.advisory, version: probe, expected, observed, scan: found[0].scan});
    }
  }
}
if (!checks.length || checks.length !== rows.length) throw Error('incomplete comparison');
const labelDifferences = checks.filter(c => c.observed !== c.expected);
const scannerDifferences = checks.filter(c => c.observed !== c.scan);
const result = {library: 'node-semver', version, cases: checks.length,
                labelDifferences, scannerDifferences};
const text = JSON.stringify(result, null, 2) + '\n';
if (process.argv[3]) fs.writeFileSync(process.argv[3], text, {flag: 'wx'});
process.stdout.write(text);
if (labelDifferences.length) process.exitCode = 1;
