'use strict';

require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { connect, disconnect } = require('../web/db');
const Event = require('../logger/Event');

async function main() {
  if (!process.argv.includes('--yes')) {
    console.error('Refusing to reset data. Rerun with --yes.');
    process.exitCode = 1;
    return;
  }

  const dataDirectory = path.join(__dirname, '..', 'data');
  fs.mkdirSync(dataDirectory, { recursive: true });
  for (const file of ['events.jsonl', 'other-events.jsonl', 'rejected.jsonl']) {
    const filePath = path.join(dataDirectory, file);
    fs.writeFileSync(filePath, '', 'utf8');
    console.log(`Cleared ${path.relative(path.join(__dirname, '..'), filePath)} (0 lines)`);
  }

  await connect();
  const result = await Event.deleteMany({});
  console.log(`Cleared MongoDB events collection (${result.deletedCount || 0} documents)`);
}

main()
  .catch(error => { console.error(`Reset failed: ${error.message}`); process.exitCode = 1; })
  .finally(() => disconnect().catch(() => {}));
