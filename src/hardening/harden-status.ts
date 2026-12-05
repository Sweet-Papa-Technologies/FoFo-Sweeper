import { ASR_RULES } from '../constants.js';
import { PS_FILE_FACTS_HELPER } from '../collectors/windows/ps-common.js';
import { runPowerShellJson } from '../platform/powershell.js';
import {
  HARDEN_SETTING_IDS,
  REPORT_ONLY_SETTING_IDS,
  type ActiveHardenRecord,
  type HardenSettingId,
} from './windows-harden.js';

/**
 * `fcsweep harden --status`: read each hardening setting without changing
 * anything, and say whether it already matches what `harden` would set.
 * FoFo Care shows one switch per setting from this.
 */

/** Raw values read from the machine. Only numbers, booleans and enumerations: no names or paths. */
export interface HardenStatusReading {
  defender_active: boolean | null;
  mp: {
    DisableRealtimeMonitoring: boolean | null;
    PUAProtection: number | null;
    MAPSReporting: number | null;
    SubmitSamplesConsent: number | null;
    AsrIds: string[];
    AsrActions: number[];
  } | null;
  tamper: boolean | null;
  explorer_smartscreen: string | null;
  users: Array<{
    edge_smartscreen: number | null;
    edge_pua: number | null;
    apphost: number | null;
    hide_file_ext: number | null;
  }>;
  wu_start_mode: string | null;
  wu_paused: boolean | null;
  pending_updates: number | null;
}

export interface HardenSettingStatus {
  id: HardenSettingId;
  name: string;
  /** What is set now (null when it could not be read) */
  current: unknown;
  /** What `harden` sets */
  recommended: unknown;
  /** true: already as recommended; false: not; null: unknown or not applicable */
  compliant: boolean | null;
  /** false for report-only settings, and for Defender ones while another antivirus is in charge */
  settable: boolean;
  /** Why it is not settable, when it is not */
  note: string | null;
  /** A revert record exists: `harden --revert --settings <id>` would restore the earlier value */
  revertible: boolean;
  revert_session_id: string | null;
}

const NAMES: Record<HardenSettingId, string> = {
  defender_realtime: 'Microsoft Defender Real-Time Protection',
  defender_pua: 'Potentially Unwanted App (PUA) Blocking',
  defender_cloud: 'Cloud-Delivered Protection',
  defender_asr: 'Attack Surface Reduction (ASR) Rules',
  smartscreen: 'SmartScreen for Apps, Edge, and Store',
  windows_update: 'Windows Update Enabled and Unpaused',
  show_file_extensions: 'Show File Extensions in Explorer',
  tamper_protection: 'Tamper Protection (Report Only)',
  pending_updates: 'Pending Windows Updates (Report Only)',
};

const DEFENDER_IDS = new Set<string>(['defender_realtime', 'defender_pua', 'defender_cloud', 'defender_asr']);

function allUsers<T>(users: HardenStatusReading['users'], test: (u: HardenStatusReading['users'][number]) => T): T[] {
  return users.map(test);
}

function evaluate(id: HardenSettingId, r: HardenStatusReading): { current: unknown; recommended: unknown; compliant: boolean | null } {
  const mp = r.mp;
  switch (id) {
    case 'defender_realtime': {
      const v = mp?.DisableRealtimeMonitoring;
      return { current: v == null ? null : v ? 'off' : 'on', recommended: 'on', compliant: v == null ? null : v === false };
    }
    case 'defender_pua': {
      const v = mp?.PUAProtection;
      const names: Record<number, string> = { 0: 'off', 1: 'on', 2: 'audit' };
      return { current: v == null ? null : names[v] ?? v, recommended: 'on', compliant: v == null ? null : v === 1 };
    }
    case 'defender_cloud': {
      const maps = mp?.MAPSReporting;
      const consent = mp?.SubmitSamplesConsent;
      if (maps == null || consent == null) return { current: null, recommended: { maps: 'advanced', samples: 'send safe samples' }, compliant: null };
      const mapsNames: Record<number, string> = { 0: 'off', 1: 'basic', 2: 'advanced' };
      const consentNames: Record<number, string> = { 0: 'always ask', 1: 'send safe samples', 2: 'never send', 3: 'send all samples' };
      return {
        current: { maps: mapsNames[maps] ?? maps, samples: consentNames[consent] ?? consent },
        recommended: { maps: 'advanced', samples: 'send safe samples' },
        // Basic and Advanced are the same today; any sending consent counts.
        compliant: maps >= 1 && (consent === 1 || consent === 3),
      };
    }
    case 'defender_asr': {
      if (!mp) return { current: null, recommended: ASR_RULES.map((rule) => rule.id), compliant: null };
      const blocking = new Set(
        mp.AsrIds.map((ruleId, i) => (mp.AsrActions[i] === 1 ? ruleId.toUpperCase() : null)).filter(Boolean) as string[]
      );
      const on = ASR_RULES.filter((rule) => blocking.has(rule.id.toUpperCase())).length;
      return {
        current: { rules_blocking: on, of: ASR_RULES.length },
        recommended: { rules_blocking: ASR_RULES.length, of: ASR_RULES.length },
        compliant: on === ASR_RULES.length,
      };
    }
    case 'smartscreen': {
      const explorerOn = r.explorer_smartscreen == null || !/^off$/i.test(r.explorer_smartscreen);
      const users = allUsers(r.users, (u) => u.edge_smartscreen !== 0 && u.edge_pua === 1 && u.apphost !== 0);
      return {
        current: { windows: r.explorer_smartscreen ?? 'default', users_protected: users.filter(Boolean).length, users: users.length },
        recommended: { windows: 'RequireAdmin', users_protected: users.length, users: users.length },
        compliant: explorerOn && users.every(Boolean),
      };
    }
    case 'windows_update': {
      if (r.wu_start_mode == null || r.wu_paused == null) return { current: null, recommended: { service: 'not disabled', paused: false }, compliant: null };
      return {
        current: { service: r.wu_start_mode, paused: r.wu_paused },
        recommended: { service: 'not disabled', paused: false },
        compliant: !/^disabled$/i.test(r.wu_start_mode) && !r.wu_paused,
      };
    }
    case 'show_file_extensions': {
      // Absent means Windows' default, which hides them.
      const users = allUsers(r.users, (u) => u.hide_file_ext === 0);
      return {
        current: { users_showing: users.filter(Boolean).length, users: users.length },
        recommended: { users_showing: users.length, users: users.length },
        compliant: users.length === 0 ? null : users.every(Boolean),
      };
    }
    case 'tamper_protection':
      return { current: r.tamper == null ? null : r.tamper ? 'on' : 'off', recommended: 'on', compliant: r.tamper };
    case 'pending_updates':
      return {
        current: r.pending_updates,
        recommended: 0,
        compliant: r.pending_updates == null ? null : r.pending_updates === 0,
      };
  }
}

export function evaluateHardenStatus(
  reading: HardenStatusReading,
  active: Map<string, ActiveHardenRecord>
): HardenSettingStatus[] {
  const anotherAv = reading.defender_active === false;
  return HARDEN_SETTING_IDS.map((id) => {
    const { current, recommended, compliant } = evaluate(id, reading);
    const reportOnly = REPORT_ONLY_SETTING_IDS.has(id);
    const defenderOff = DEFENDER_IDS.has(id) && anotherAv;
    const found = active.get(id);
    return {
      id,
      name: NAMES[id],
      current,
      recommended,
      compliant: defenderOff ? null : compliant,
      settable: !reportOnly && !defenderOff,
      note: reportOnly
        ? id === 'tamper_protection'
          ? 'Can only be turned on in Windows Security'
          : 'Install updates from Windows Update'
        : defenderOff
          ? 'Microsoft Defender is not the active antivirus'
          : null,
      revertible: Boolean(found),
      revert_session_id: found?.sessionId ?? null,
    };
  });
}

/** Reads everything in one PowerShell run. Works without elevation for most values. */
export async function readWindowsHardenStatus(): Promise<HardenStatusReading | null> {
  const res = await runPowerShellJson<HardenStatusReading>(
    `
${PS_FILE_FACTS_HELPER}
$ErrorActionPreference = 'SilentlyContinue'
function Read-Value($path, $name) {
  try { return (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}
function As-Int($v) { if ($null -eq $v) { return $null }; try { return [int]$v } catch { return $null } }
$out = [ordered]@{}
try {
  $st = Get-MpComputerStatus -ErrorAction Stop
  $out.defender_active = ([string]$st.AMRunningMode -eq 'Normal')
  $out.tamper = [bool]$st.IsTamperProtected
} catch { $out.defender_active = $null; $out.tamper = $null }
try {
  $p = Get-MpPreference -ErrorAction Stop
  $out.mp = [ordered]@{
    DisableRealtimeMonitoring = $p.DisableRealtimeMonitoring
    PUAProtection = As-Int $p.PUAProtection
    MAPSReporting = As-Int $p.MAPSReporting
    SubmitSamplesConsent = As-Int $p.SubmitSamplesConsent
    AsrIds = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { [string]$_ })
    AsrActions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ })
  }
} catch { $out.mp = $null }
$es = Read-Value 'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer' 'SmartScreenEnabled'
$out.explorer_smartscreen = if ($null -eq $es) { $null } else { [string]$es }
$sids = @(Get-LoadedUserHives)
$roots = if ($sids.Count -eq 0) { @('Registry::HKEY_CURRENT_USER') } else { @($sids | ForEach-Object { 'Registry::HKEY_USERS\\' + $_ }) }
$users = @()
foreach ($r in $roots) {
  $users += [ordered]@{
    edge_smartscreen = As-Int (Read-Value ($r + '\\SOFTWARE\\Microsoft\\Edge') 'SmartScreenEnabled')
    edge_pua = As-Int (Read-Value ($r + '\\SOFTWARE\\Microsoft\\Edge') 'SmartScreenPuaEnabled')
    apphost = As-Int (Read-Value ($r + '\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppHost') 'EnableWebContentEvaluation')
    hide_file_ext = As-Int (Read-Value ($r + '\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced') 'HideFileExt')
  }
}
$out.users = @($users)
try {
  $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='wuauserv'" -ErrorAction Stop
  $out.wu_start_mode = [string]$svc.StartMode
} catch { $out.wu_start_mode = $null }
$ux = 'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings'
$paused = $false
if (Test-Path -LiteralPath $ux) {
  $props = Get-ItemProperty -LiteralPath $ux
  foreach ($pn in @('PauseUpdatesExpiryTime','PauseFeatureUpdatesStartTime','PauseFeatureUpdatesEndTime','PauseQualityUpdatesStartTime','PauseQualityUpdatesEndTime')) {
    if ($props -and $props.PSObject.Properties[$pn]) { $paused = $true }
  }
}
$out.wu_paused = $paused
$out.pending_updates = $null
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $searcher.Online = $false
  $out.pending_updates = [int]$searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0").Updates.Count
} catch {}
$out | ConvertTo-Json -Depth 6 -Compress
`,
    { timeoutMs: 45_000 }
  );
  if (!res.ok || !res.data) return null;
  const data = res.data;
  return {
    ...data,
    users: Array.isArray(data.users) ? data.users : data.users ? [data.users as never] : [],
    mp: data.mp
      ? {
          ...data.mp,
          AsrIds: Array.isArray(data.mp.AsrIds) ? data.mp.AsrIds : [],
          AsrActions: Array.isArray(data.mp.AsrActions) ? data.mp.AsrActions : [],
        }
      : null,
  };
}
