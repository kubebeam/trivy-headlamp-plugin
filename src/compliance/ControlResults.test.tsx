import { render, screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { ControlResults } from './ControlResults';

const mocks = vi.hoisted(() => ({
  controlID: '',
  reports: {} as Record<string, object[]>,
  errors: {} as Record<string, string[]>,
}));

vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  Link: ({ routeName, params, children }) => (
    <a href={`${routeName}/${params.namespace}/${params.name}`}>{children}</a>
  ),
  NameValueTable: () => null,
  SectionBox: ({ title, children }) => (
    <section>
      <h2>{title}</h2>
      {children}
    </section>
  ),
  Table: ({ data, columns }) => (
    <ul>
      {data.map((original, index) => (
        <li key={index}>
          {columns[0].Cell({
            cell: { getValue: () => columns[0].accessorFn(original) },
            row: { original },
          })}
        </li>
      ))}
    </ul>
  ),
}));
vi.mock('../common/ReportList', () => ({
  useCombinedReportList: (namespaced: string, cluster: string) => ({
    reports: [...(mocks.reports[cluster] ?? []), ...(mocks.reports[namespaced] ?? [])],
    errors: [...(mocks.errors[namespaced] ?? []), ...(mocks.errors[cluster] ?? [])],
  }),
  ReportListContent: ({ result, children }) => (
    <>
      {result.errors.map(error => (
        <p key={error}>{error}</p>
      ))}
      {children}
    </>
  ),
}));
vi.mock('../common/url', () => ({ getURLSegments: () => [mocks.controlID] }));
vi.mock('../index', () => ({
  RoutingPath: {
    ConfigAuditReportDetail: '/config',
    RbacAssessmentReportDetail: '/rbac',
    InfraAssessmentReportDetail: '/infra',
  },
}));
vi.mock('../model', () => ({
  configauditreportClass: 'config',
  clusterconfigauditreportClass: 'cluster-config',
  rbacassessmentreportClass: 'rbac',
  clusterrbacassessmentreportClass: 'cluster-rbac',
  infraassessmentreportClass: 'infra',
  clusterinfraassessmentreportClass: 'cluster-infra',
}));

function report(name: string, checkID: string, { success = false, namespace = 'team-a' } = {}) {
  return {
    metadata: { name, namespace, labels: { 'trivy-operator.resource.name': name } },
    report: { checks: [{ checkID, success, severity: 'HIGH', title: `Title of ${checkID}` }] },
  };
}

const links = () => screen.queryAllByRole('link').map(link => link.getAttribute('href'));

beforeEach(() => {
  mocks.controlID = 'AVD-KSV-0014';
  mocks.reports = {};
  mocks.errors = {};
});

it('lists resources that fail the check, whichever ID format their report uses', () => {
  mocks.reports.config = [
    report('current-format', 'AVD-KSV-0014'),
    report('old-format', 'KSV014'),
    report('other-check', 'AVD-KSV-0104'),
    report('passing', 'AVD-KSV-0014', { success: true }),
  ];
  render(<ControlResults />);

  expect(links()).toEqual(['/config/team-a/current-format', '/config/team-a/old-format']);
  expect(screen.getByText('AVD-KSV-0014: Title of AVD-KSV-0014')).toBeTruthy();
});

it('searches every report type and links to the matching detail page', () => {
  for (const type of ['config', 'rbac', 'infra']) {
    mocks.reports[type] = [report(type, 'AVD-KSV-0014')];
    mocks.reports[`cluster-${type}`] = [
      report(`cluster-${type}`, 'AVD-KSV-0014', { namespace: null }),
    ];
  }
  render(<ControlResults />);

  expect(links()).toEqual([
    '/config/-/cluster-config',
    '/config/team-a/config',
    '/rbac/-/cluster-rbac',
    '/rbac/team-a/rbac',
    '/infra/-/cluster-infra',
    '/infra/team-a/infra',
  ]);
});

it('names RBAC resources by their owner when the report has no resource name', () => {
  const rbac = report('clusterrole-565fd84cf', 'AVD-KSV-0014');
  mocks.reports['cluster-rbac'] = [
    { ...rbac, metadata: { ...rbac.metadata, labels: {}, ownerReferences: [{ name: 'admin' }] } },
  ];
  render(<ControlResults />);

  expect(screen.getByRole('link').textContent).toBe('admin');
});

it('shows an error once when several report types return it', () => {
  mocks.errors['cluster-config'] = ['No cluster access'];
  mocks.errors['cluster-rbac'] = ['No cluster access'];
  render(<ControlResults />);

  expect(screen.getAllByText('No cluster access')).toHaveLength(1);
});
