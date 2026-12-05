import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventBus } from '../src/output/events.js';
import {
  findActiveHardenRecords,
  parseHardenSettingIds,
  runHardenApply,
  runHardenRevert,
  runHardenRevertSettings,
  type HardenBackend,
} from '../src/hardening/windows-harden.js';
import { evaluateHardenStatus, type HardenStatusReading } from '../src/hardening/harden-status.js';
import type { HardenManifest, HardenSettingRecord, PreflightResult } from '../src/types.js';

// Per-setting hardening for FoFo Care's "Protect my PC" switches (v0.1.1).

const HARDENED: Record<string, unknown> = {
  defender_realtime: false,
  defender_pua: 1,
  defender_cloud: 'Advanced',
  defender_asr: 'on',
  smartscreen: 'RequireAdmin',
  windows_update: 'Manual',
  show_file_extensions: 0,
};

function backendFor(state: Record<string, unknown>): HardenBackend {
  const apply = (id: string) => async (): Promise<HardenSettingRecord> => {
    const prior = state[id];
    state[id] = HARDENED[id];
    return { id, name: id, status: 'applied', prior_value: prior, new_value: HARDENED[id], timestamp: new Date().toISOString() };
  };
  const report = (id: string) => async (): Promise<HardenSettingRecord> => ({
    id,
    name: id,
    status: 'report_only',
    prior_value: null,
    new_value: null,
    timestamp: new Date().toISOString(),
  });
  return {
    applyDefenderRealtime: apply('defender_realtime'),
    applyDefenderPua: apply('defender_pua'),
    applyDefenderCloud: apply('defender_cloud'),
    applyDefenderAsr: apply('defender_asr'),
    applySmartScreen: apply('smartscreen'),
    applyWindowsUpdate: apply('windows_update'),
    applyShowFileExtensions: apply('show_file_extensions'),
    checkTamperProtection: report('tamper_protection'),
    checkPendingUpdates: report('pending_updates'),
    async revertSetting(record) {
      state[record.id] = record.prior_value;
      return { ok: true, message: `Restored ${record.id}` };
    },
  };
}

const ORIGINAL: Record<string, unknown> = {
  defender_realtime: true,
  defender_pua: 0,
  defender_cloud: 'Disabled',
  defender_asr: 'off',
  smartscreen: 'Off',
  windows_update: 'Disabled',
  show_file_extensions: 1,
};

function withRoot(fn: (root: string, session: (id: string) => { id: string; dir: string }) => Promise<void>) {
  return async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fcsweep-harden-settings-'));
    const session = (id: string) => {
      const dir = path.join(root, id);
      fs.mkdirSync(dir, { recursive: true });
      return { id, dir };
    };
    try {
      await fn(root, session);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  };
}

const quietBus = () => new EventBus({ json: false, quiet: true });
const manifestOf = (dir: string): HardenManifest =>
  JSON.parse(fs.readFileSync(path.join(dir, 'harden-manifest.json'), 'utf8'));

describe('harden --settings', () => {
  it('parses known ids and refuses unknown ones', () => {
    assert.deepEqual(parseHardenSettingIds('smartscreen, defender_pua,smartscreen'), ['smartscreen', 'defender_pua']);
    assert.throws(() => parseHardenSettingIds('smartscreen,turn_off_everything'), /Unknown hardening setting: turn_off_everything/);
    assert.throws(() => parseHardenSettingIds(' , '), /at least one/);
  });

  it(
    'applies three settings, reverts one, and leaves the other two applied',
    withRoot(async (_root, session) => {
      const state = { ...ORIGINAL };
      const backend = backendFor(state);
      const s1 = session('2026-12-05T10-00-00Z-aaaaaa');

      await runHardenApply({ sessionId: s1.id, sessionDir: s1.dir, bus: quietBus(), backend, only: ['smartscreen', 'defender_pua', 'show_file_extensions'] });
      assert.equal(state.smartscreen, 'RequireAdmin');
      assert.equal(state.defender_pua, 1);
      assert.equal(state.show_file_extensions, 0);
      // Untouched
      assert.equal(state.defender_realtime, true);
      assert.equal(state.windows_update, 'Disabled');

      const res = await runHardenRevertSettings({ sessions: [s1], only: ['defender_pua'], bus: quietBus(), backend });
      assert.deepEqual(res, { reverted: 1, failed: 0, notApplied: 0 });
      assert.equal(state.defender_pua, 0);
      assert.equal(state.smartscreen, 'RequireAdmin');
      assert.equal(state.show_file_extensions, 0);
      const active = findActiveHardenRecords([s1]);
      assert.deepEqual([...active.keys()].sort(), ['show_file_extensions', 'smartscreen']);
    })
  );

  it(
    'reverting a setting that was never applied is a no-op',
    withRoot(async (_root, session) => {
      const state = { ...ORIGINAL };
      const s1 = session('2026-12-05T10-00-00Z-aaaaaa');
      const res = await runHardenRevertSettings({ sessions: [s1], only: ['windows_update'], bus: quietBus(), backend: backendFor(state) });
      assert.deepEqual(res, { reverted: 0, failed: 0, notApplied: 1 });
      assert.deepEqual(state, ORIGINAL);
    })
  );

  it(
    'applying settings one run at a time keeps every earlier revert record',
    withRoot(async (_root, session) => {
      const state = { ...ORIGINAL };
      const backend = backendFor(state);
      const s1 = session('2026-12-05T10-00-00Z-aaaaaa');
      await runHardenApply({ sessionId: s1.id, sessionDir: s1.dir, bus: quietBus(), backend, only: ['smartscreen'] });
      await runHardenApply({ sessionId: s1.id, sessionDir: s1.dir, bus: quietBus(), backend, only: ['windows_update'] });
      const ids = manifestOf(s1.dir).settings.filter((s) => s.status === 'applied').map((s) => s.id).sort();
      assert.deepEqual(ids, ['smartscreen', 'windows_update']);

      // The whole-session revert (no --settings) still restores both.
      await runHardenRevert({ sessionDir: s1.dir, bus: quietBus(), backend });
      assert.deepEqual(state, ORIGINAL);
    })
  );

  it(
    're-applying, in the same or a later session, still reverts to the value before the first change',
    withRoot(async (_root, session) => {
      const state = { ...ORIGINAL };
      const backend = backendFor(state);
      const s1 = session('2026-12-05T10-00-00Z-aaaaaa');
      const s2 = session('2026-12-06T10-00-00Z-bbbbbb');

      await runHardenApply({ sessionId: s1.id, sessionDir: s1.dir, bus: quietBus(), backend, only: ['smartscreen'] });
      // Again in the same session: used to overwrite the prior value with the hardened one.
      await runHardenApply({ sessionId: s1.id, sessionDir: s1.dir, bus: quietBus(), backend, only: ['smartscreen'] });
      // And in a newer session.
      await runHardenApply({
        sessionId: s2.id,
        sessionDir: s2.dir,
        bus: quietBus(),
        backend,
        only: ['smartscreen'],
        active: findActiveHardenRecords([s2, s1]),
      });
      assert.equal(manifestOf(s1.dir).settings.find((s) => s.id === 'smartscreen')?.status, 'superseded');
      const active = findActiveHardenRecords([s2, s1]);
      assert.equal(active.get('smartscreen')?.sessionId, s2.id);
      assert.equal(active.get('smartscreen')?.record.prior_value, 'Off');

      await runHardenRevertSettings({ sessions: [s2, s1], only: ['smartscreen'], bus: quietBus(), backend });
      assert.equal(state.smartscreen, 'Off');
      assert.equal(findActiveHardenRecords([s2, s1]).size, 0);
    })
  );

  it(
    'a later skip (another antivirus arrived) keeps the record a revert needs',
    withRoot(async (_root, session) => {
      const state = { ...ORIGINAL };
      const backend = backendFor(state);
      const s1 = session('2026-12-05T10-00-00Z-aaaaaa');
      await runHardenApply({ sessionId: s1.id, sessionDir: s1.dir, bus: quietBus(), backend, only: ['defender_pua'] });
      const preflight = { av_products: [{ display_name: 'Bitdefender Antivirus', product_state: 266240, enabled: true, up_to_date: true }] } as PreflightResult;
      await runHardenApply({ sessionId: s1.id, sessionDir: s1.dir, bus: quietBus(), backend, preflight, only: ['defender_pua'] });
      const rec = manifestOf(s1.dir).settings.find((s) => s.id === 'defender_pua');
      assert.equal(rec?.status, 'applied');
      assert.equal(rec?.prior_value, 0);
    })
  );
});

describe('harden --status', () => {
  const reading: HardenStatusReading = {
    defender_active: true,
    mp: {
      DisableRealtimeMonitoring: false,
      PUAProtection: 0,
      MAPSReporting: 2,
      SubmitSamplesConsent: 1,
      AsrIds: [],
      AsrActions: [],
    },
    tamper: true,
    explorer_smartscreen: null,
    users: [
      { edge_smartscreen: null, edge_pua: 1, apphost: null, hide_file_ext: 0 },
      { edge_smartscreen: 0, edge_pua: 1, apphost: null, hide_file_ext: null },
    ],
    wu_start_mode: 'Manual',
    wu_paused: true,
    pending_updates: 0,
  };

  it('says which settings already match what harden would set', () => {
    const byId = Object.fromEntries(evaluateHardenStatus(reading, new Map()).map((s) => [s.id, s]));
    assert.equal(byId.defender_realtime.compliant, true);
    assert.equal(byId.defender_pua.compliant, false);
    assert.equal(byId.defender_cloud.compliant, true);
    assert.equal(byId.defender_asr.compliant, false);
    assert.equal(byId.smartscreen.compliant, false, 'one user has Edge SmartScreen off');
    assert.equal(byId.windows_update.compliant, false, 'paused');
    assert.equal(byId.show_file_extensions.compliant, false, 'unset means hidden');
    assert.equal(byId.tamper_protection.settable, false);
    assert.equal(byId.pending_updates.compliant, true);
    assert.equal(Object.keys(byId).length, 9);
  });

  it('marks Defender settings not settable while another antivirus is in charge, and reports revert records', () => {
    const active = new Map([
      ['smartscreen', { sessionId: 's1', sessionDir: '/x', record: { id: 'smartscreen', name: 'x', status: 'applied' as const, prior_value: 'Off', new_value: 'RequireAdmin', timestamp: '' } }],
    ]);
    const byId = Object.fromEntries(evaluateHardenStatus({ ...reading, defender_active: false }, active).map((s) => [s.id, s]));
    assert.equal(byId.defender_pua.settable, false);
    assert.equal(byId.defender_pua.compliant, null);
    assert.equal(byId.smartscreen.settable, true);
    assert.equal(byId.smartscreen.revertible, true);
    assert.equal(byId.smartscreen.revert_session_id, 's1');
    assert.equal(byId.windows_update.revertible, false);
  });
});
