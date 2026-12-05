import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { runCli } from '../src/cli.js';
import { EXIT_CODES, VERSION } from '../src/constants.js';

async function capture(argv: string[]): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const write = process.stdout.write.bind(process.stdout);
  const writeErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string) => ((out += chunk), true)) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string) => ((err += chunk), true)) as typeof process.stderr.write;
  try {
    const code = await runCli(argv);
    return { code, out, err };
  } finally {
    process.stdout.write = write;
    process.stderr.write = writeErr;
  }
}

describe('CLI additions for FoFo Care (v0.1.1)', () => {
  it('--version --json prints the version as JSON', async () => {
    const { code, out } = await capture(['--version', '--json']);
    assert.equal(code, EXIT_CODES.OK);
    assert.deepEqual(JSON.parse(out), { version: VERSION });
    assert.equal((await capture(['--version'])).out, `fcsweep ${VERSION}\n`);
  });

  it('harden refuses an unknown setting id and --status with other flags', async () => {
    // Both are refused while parsing, before the Windows-only check.
    assert.equal((await capture(['harden', '--settings', 'smartscreen,everything'])).code, EXIT_CODES.ERROR);
    assert.equal((await capture(['harden', '--status', '--revert'])).code, EXIT_CODES.ERROR);
  });
});
