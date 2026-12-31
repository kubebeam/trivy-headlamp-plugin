import { render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { ControlResults } from './ControlResults';

const { reports } = vi.hoisted(() => {
  const report = (name: string, checkID: string, success = false) => ({
    metadata: { name, namespace: 'team-a', labels: { 'trivy-operator.resource.name': name } },
    report: { checks: [{ checkID, success, severity: 'HIGH', title: `Title of ${checkID}` }] },
  });
  return {
    reports: [
      report('current-format', 'AVD-KSV-0014'),
      report('old-format', 'KSV014'),
      report('other-check', 'AVD-KSV-0104'),
      report('passing', 'AVD-KSV-0014', true),
    ],
  };
});

vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  Link: ({ children }) => <a href="/">{children}</a>,
  NameValueTable: () => null,
  SectionBox: ({ title, children }) => (
    <section>
      <h2>{title}</h2>
      {children}
    </section>
  ),
  Table: ({ data }) => (
    <ul>
      {data.map(({ metadata }) => (
        <li key={metadata.name}>{metadata.name}</li>
      ))}
    </ul>
  ),
}));
vi.mock('../common/ReportList', () => ({
  useReportList: () => ({ reports }),
  ReportListContent: ({ children }) => <>{children}</>,
}));
vi.mock('../common/url', () => ({ getURLSegments: () => ['AVD-KSV-0014'] }));
vi.mock('../index', () => ({ RoutingPath: {} }));
vi.mock('../model', () => ({ configauditreportClass: {} }));

it('lists resources that fail the check, whichever ID format their report uses', () => {
  render(<ControlResults />);

  expect(screen.getAllByRole('listitem').map(item => item.textContent)).toEqual([
    'current-format',
    'old-format',
  ]);
  expect(screen.getByText('AVD-KSV-0014: Title of AVD-KSV-0014')).toBeTruthy();
});
