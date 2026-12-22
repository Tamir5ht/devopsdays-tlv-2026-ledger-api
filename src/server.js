'use strict';
// ledger-api entry point
const minimist = require('minimist');
const { createApp } = require('./app');

const args = minimist(process.argv.slice(2), { default: { port: 8080 } });
createApp().listen(args.port, () => console.log(`ledger-api listening on ${args.port}`));
