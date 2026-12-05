import type { FindingFacts } from '../types.js';

/**
 * A short description of a finding that is safe to show in an app or hand to
 * a language model: it is built only from the finding's kind and from
 * measured, enumerated facts (signature status, folder class, hidden flag, and
 * so on), never from `untrusted` strings or `location`, which can carry names
 * an attacker chose. Anything not on the allow-lists below is left out.
 *
 * Example: "Startup entry running an unsigned program from a user-writable folder".
 */

const NOUNS: Record<string, string> = {
  autorun_registry: 'Startup entry',
  autorun_startup: 'Startup folder item',
  scheduled_task: 'Scheduled task',
  service: 'Service',
  kernel_driver: 'Kernel driver',
  wmi_subscription: 'WMI event subscription',
  hijack: 'System setting hijack',
  process: 'Running program',
  browser_extension: 'Browser extension',
  browser_notification: 'Website notification permission',
  browser_policy: 'Browser policy',
  browser_settings: 'Browser settings change',
  proxy_setting: 'Proxy setting',
  dns_setting: 'DNS setting',
  hosts_entry: 'Hosts file entry',
  root_certificate: 'Root certificate',
  defender_exclusion: 'Microsoft Defender exclusion',
  defender_policy: 'Microsoft Defender policy',
  installed_program: 'Installed program',
  run_mru: 'Recent Run box command',
  ps_history: 'PowerShell history entry',
  firewall_rule: 'Firewall rule',
  firewall_profile: 'Firewall setting',
  launch_item: 'Launch agent or daemon',
  login_item: 'Login item',
  config_profile: 'Configuration profile',
  cron_job: 'Scheduled cron job',
  posture: 'Security setting',
};

const HIJACK_NOUNS: Record<string, string> = {
  ifeo_debugger: 'Program launch redirect (IFEO debugger)',
  winlogon_shell: 'Windows sign-in shell change',
  winlogon_userinit: 'Windows sign-in program change',
  appinit_dlls: 'DLL injected into every program (AppInit)',
  boot_execute: 'Program run at boot (BootExecute)',
  active_setup: 'Active Setup entry',
  shell_ext: 'Explorer shell extension',
  bho: 'Browser helper object',
};

/** Kinds whose facts describe a program the item runs or is. */
const RUNS_A_PROGRAM = new Set([
  'autorun_registry',
  'autorun_startup',
  'scheduled_task',
  'service',
  'kernel_driver',
  'wmi_subscription',
  'hijack',
  'process',
  'launch_item',
  'login_item',
  'cron_job',
]);

const SIGNATURE: Record<string, string> = {
  NotSigned: 'an unsigned program',
  HashMismatch: 'a program whose signature does not match',
  NotTrusted: 'a program with an untrusted signature',
  AdHoc: 'an ad-hoc signed program',
  UnknownError: 'a program whose signature could not be checked',
};

const FOLDER: Record<string, string> = {
  user_writable: 'from a user-writable folder',
  user_personal: 'from a personal folder',
};

const BROWSERS = new Set(['Chrome', 'Edge', 'Brave', 'Firefox', 'Safari', 'Opera', 'Vivaldi', 'Chromium']);

const EXCLUSION_TARGET: Record<string, string> = {
  ExclusionPath: 'a folder or file',
  ExclusionProcess: 'a program',
  ExclusionExtension: 'a file type',
  ExclusionIpAddress: 'an IP address',
};

/** Catalog names (data/programs.json) only ever look like this. */
const CATALOG_NAME = /^[A-Za-z0-9][A-Za-z0-9 .+&-]{0,39}$/;

export const LABEL_MAX_CHARS = 120;

export function buildFindingLabel(kind: string, facts: FindingFacts): string {
  const parts: string[] = [];

  let noun = NOUNS[kind] ?? 'Item';
  if (kind === 'hijack' && typeof facts.hijack_type === 'string' && HIJACK_NOUNS[facts.hijack_type]) {
    noun = HIJACK_NOUNS[facts.hijack_type];
  }
  if (kind === 'installed_program' && facts.program_tag === 'remote_access_tool') noun = 'Remote access program';
  if (kind === 'installed_program' && facts.program_tag === 'bundleware') noun = 'Bundled adware program';
  if (
    kind === 'installed_program' &&
    facts.program_tag &&
    typeof facts.program_tag_name === 'string' &&
    CATALOG_NAME.test(facts.program_tag_name)
  ) {
    noun += ` (${facts.program_tag_name})`;
  }
  if ((kind.startsWith('browser_')) && typeof facts.browser === 'string' && BROWSERS.has(facts.browser)) {
    noun = `${facts.browser} ${noun.charAt(0).toLowerCase()}${noun.slice(1)}`;
  }
  if (facts.is_kernel_driver === true && kind !== 'kernel_driver') noun += ' (kernel driver)';
  if (facts.hidden_task === true) noun += ' (hidden)';
  parts.push(noun);

  if (kind === 'browser_extension' && facts.force_installed === true) parts.push('forced on by a policy');
  if (kind === 'browser_policy' && facts.force_installed === true) parts.push('forcing an extension');
  if (kind === 'defender_exclusion' && typeof facts.exclusion_type === 'string' && EXCLUSION_TARGET[facts.exclusion_type]) {
    parts.push(`for ${EXCLUSION_TARGET[facts.exclusion_type]}`);
  }
  if (kind === 'root_certificate' && facts.in_ms_root_list === false) parts.push("not on Microsoft's trusted list");

  if (RUNS_A_PROGRAM.has(kind)) {
    const program = facts.file_exists === false
      ? 'a program that is no longer there'
      : (typeof facts.sig_status === 'string' && SIGNATURE[facts.sig_status]) || null;
    const folder = typeof facts.path_class === 'string' ? FOLDER[facts.path_class] : undefined;
    if (program) parts.push(`${kind === 'process' ? 'is' : 'running'} ${program}`);
    if (folder && facts.file_exists !== false) parts.push(program ? folder : `running a program ${folder}`);
  }
  if (facts.is_boot_start === true) parts.push('starts at boot');
  if (facts.defender_hit === true) parts.push('flagged by Microsoft Defender');

  // "X running Y from Z, flagged by Microsoft Defender"
  let label = parts[0];
  for (const part of parts.slice(1)) {
    label += part === 'flagged by Microsoft Defender' || part === 'starts at boot' ? `, ${part}` : ` ${part}`;
  }
  return label.length > LABEL_MAX_CHARS ? `${label.slice(0, LABEL_MAX_CHARS - 3)}...` : label;
}
