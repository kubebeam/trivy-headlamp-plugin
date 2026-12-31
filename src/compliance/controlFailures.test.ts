import { expect, it } from 'vitest';
import { getControlFailures } from './controlFailures';

const updateTimestamp = '2026-01-01T00:00:00Z';
const check = (success: boolean) => ({ checkID: 'AVD-KSV-0014', severity: 'HIGH', success });

it('reads the failures from a summary report', () => {
  const failures = getControlFailures({
    updateTimestamp,
    summaryReport: { controlCheck: [{ id: '1.0', totalFail: 6 }, { id: '1.1' }] },
  });

  expect(failures?.get('1.0')).toBe(6);
  expect(failures?.get('1.1')).toBeUndefined();
});

it('counts the failed checks in a detail report', () => {
  const failures = getControlFailures({
    updateTimestamp,
    detailReport: {
      results: [
        { id: '1.0', checks: [check(false), check(true), check(false)] },
        { id: '1.1', checks: [check(true)] },
        { id: '1.2', checks: null },
      ],
    },
  });

  expect(failures?.get('1.0')).toBe(2);
  expect(failures?.get('1.1')).toBe(0);
  expect(failures?.get('1.2')).toBeUndefined();
});

it('returns nothing when the report has not been calculated', () => {
  expect(getControlFailures(undefined)).toBeUndefined();
  expect(getControlFailures({ updateTimestamp })).toBeUndefined();
});
