import { describe, expect, it } from 'vitest';
import { normalizeCheckID } from './checkID';

describe('normalizeCheckID', () => {
  it.each([
    ['AVD-KSV-0014', 'KSV014'],
    ['AVD-KSV-0014', 'KSV-0014'],
    ['AVD-KCV-0048', 'KCV0048'],
    ['avd-ksv-0014', 'AVD-KSV-0014'],
  ])('matches %s with %s', (a, b) => {
    expect(normalizeCheckID(a)).toBe(normalizeCheckID(b));
  });

  it.each([
    ['AVD-KSV-0014', 'AVD-KSV-0104'],
    ['AVD-KSV-0014', 'KSV140'],
    ['AVD-KSV-0001', 'AVD-KCV-0001'],
  ])('tells %s from %s', (a, b) => {
    expect(normalizeCheckID(a)).not.toBe(normalizeCheckID(b));
  });

  it('keeps unknown formats unchanged', () => {
    expect(normalizeCheckID('my-custom-check')).toBe('my-custom-check');
  });
});
