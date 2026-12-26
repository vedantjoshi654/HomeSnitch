import {
  ALL_DAYS_MASK,
  alertTypeLabel,
  categoryLabel,
  daysText,
  formatBytes,
  formatDuration,
  formatPercent,
  restrictionList,
  scheduleActionText,
  toMB,
} from '../src/format'

function assertEqual<T>(actual: T, expected: T, msg: string): void {
  if (actual !== expected) {
    throw new Error(`${msg}: got ${JSON.stringify(actual)}, want ${JSON.stringify(expected)}`)
  }
}

function assertIncludes(arr: string[], item: string, msg: string): void {
  if (!arr.includes(item)) {
    throw new Error(`${msg}: ${JSON.stringify(arr)} missing ${JSON.stringify(item)}`)
  }
}

assertEqual(formatBytes(0), '0 B', 'zero bytes')
assertEqual(formatBytes(1536), '1.50 KB', '1.5 KB')
assertEqual(formatBytes(5 * 1024 * 1024), '5.00 MB', '5 MB')
assertEqual(formatPercent(3, 4), '75%', 'percent')
assertEqual(formatPercent(1, 0), '0%', 'zero total percent')
assertEqual(formatDuration(3665), '1h 1m', 'duration')
assertEqual(toMB(2 * 1024 * 1024 + 512 * 1024), 2.5, 'toMB')

assertEqual(categoryLabel('cname-cloak'), 'CNAME cloak', 'cname cloak label')
assertEqual(alertTypeLabel('lateral_scan'), 'Lateral scan', 'lateral scan label')
assertEqual(alertTypeLabel('dns_anomaly'), 'DNS anomaly', 'dns anomaly label')
assertEqual(daysText(ALL_DAYS_MASK), 'Every day', 'all days')
assertEqual(daysText(0b0011111), 'Weekdays', 'weekdays')
assertEqual(daysText(0b1100000), 'Weekends', 'weekends')
assertEqual(scheduleActionText('lan_only'), 'Local network only', 'schedule lan_only')
assertEqual(scheduleActionText('quarantine'), 'Block internet (quarantine)', 'schedule quarantine')

const r = restrictionList(
  {
    effective_flags: 1 | 2 | 4 | 8,
    manual_flags: 1,
    schedule_flags: 2,
    playbook_flags: 0,
    policy_class: 'C',
    arp_intercept: true,
    bypass_until: 2000,
  },
  1000,
)
assertIncludes(r, 'Internet access blocked (quarantine)', 'flag 1')
assertIncludes(r, 'Local network only', 'flag 2')
assertIncludes(r, 'Lateral scans are logged', 'flag 4')
assertIncludes(r, 'Direct DNS bypass attempts are flagged', 'flag 8')
assertIncludes(r, 'ARP interception on', 'arp')
assertIncludes(r, 'Bypass window active', 'bypass')

console.log('web/tests/format.test.ts: all assertions passed')
