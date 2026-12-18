#!/usr/bin/env node

const { runScanCli } = require("../dist/cli.js");

runScanCli(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
