import { fireEvent, render, screen, within } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, expect, it, vi } from 'vitest';
import { finding, report } from './testFixtures';
import { VulnerabilityList } from './Vulnerabilities';

const { useCluster, namespacedList, clusterList } = vi.hoisted(() => ({
  useCluster: vi.fn(),
  namespacedList: vi.fn(),
  clusterList: vi.fn(),
}));

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  K8s: { useCluster },
  registerRoute: vi.fn(),
  registerSidebarEntry: vi.fn(),
}));
vi.mock('../model', () => ({
  vulnerabilityreportClass: { useList: namespacedList },
  clustervulnerabilityreportClass: { useList: clusterList },
}));
vi.mock('../index', () => ({
  RoutingPath: {
    TrivyVulnerabilityReportDetails: 'Vulnerability Report',
    SbomReportDetail: 'SBOM',
  },
}));
vi.mock('recharts', async importOriginal => ({
  ...(await importOriginal<typeof import('recharts')>()),
  ResponsiveContainer: () => null,
}));
vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  EmptyContent: ({ children }) => <div>{children}</div>,
  Loader: () => <div>Loading reports</div>,
  SectionBox: ({ children, title }) => (
    <section>
      {title}
      {children}
    </section>
  ),
  StatusLabel: ({ children }) => <span>{children}</span>,
  DateLabel: ({ date }) => <span>{date}</span>,
  Link: ({ children, routeName, params }) => (
    <a href={`/${routeName}/${params.namespace}/${params.name}`}>{children}</a>
  ),
  Tabs: ({ defaultIndex, onTabChanged, tabs }) => (
    <>
      <div role="tablist">
        {tabs.map(({ label }, index) => (
          <button
            key={label}
            type="button"
            role="tab"
            aria-selected={defaultIndex === index}
            onClick={() => onTabChanged(index)}
          >
            {label}
          </button>
        ))}
      </div>
      <div role="tabpanel">{tabs[defaultIndex].component}</div>
    </>
  ),
  Table: ({ data, columns }) => (
    <table>
      <thead>
        <tr>
          {columns.map(({ header }) => (
            <th key={header}>{header}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {data.map((original, i) => (
          <tr key={i}>
            {columns.map(({ header, Cell, accessorKey, accessorFn }) => (
              <td key={header}>
                {Cell
                  ? Cell({ row: { original } })
                  : ((accessorFn ? accessorFn(original) : original[accessorKey]) as ReactNode)}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  ),
}));

function result(json: ReturnType<typeof report>[], cluster = 'wl-calico') {
  return {
    items: json.map(jsonData => ({ jsonData })),
    clusterResults: { [cluster]: { isLoading: false } },
  };
}

function selectOption(field: string, option: string) {
  const input = screen.getByRole('combobox', { name: field });
  fireEvent.mouseDown(input);
  fireEvent.click(within(screen.getByRole('listbox')).getByRole('option', { name: option }));
}

beforeEach(() => {
  vi.resetAllMocks();
  localStorage.clear();
  useCluster.mockReturnValue('wl-calico');
  namespacedList.mockReturnValue(
    result([
      report('team-a', 'app-scan', [
        finding('CVE-2025-1001', 'HIGH', '2.0'),
        finding('CVE-2025-1002', 'LOW'),
      ]),
      report('team-b', 'other-scan', [finding('CVE-2025-1001', 'CRITICAL')]),
    ])
  );
  clusterList.mockReturnValue({ items: [], errors: [{ status: 403 }] });
});

it('keeps namespace findings and options when cluster access is denied, sharing filters across views', () => {
  render(<VulnerabilityList />);
  expect(screen.getByRole('alert').textContent).toContain('permission to list cluster-scoped');
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('3')
  ).toBeTruthy();
  expect(
    within(screen.getByRole('region', { name: 'Unique vulnerability IDs' })).getByText('2')
  ).toBeTruthy();
  expect(screen.queryByText('Cluster-scoped findings')).toBeNull();
  selectOption('Namespace', 'team-a');
  selectOption('Fix availability', 'Fix reported');
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('1')
  ).toBeTruthy();

  fireEvent.click(screen.getByRole('tab', { name: 'CVE' }));
  expect(screen.getByText('All (1/1)')).toBeTruthy();
  expect(screen.queryByRole('combobox', { name: 'Namespace' })).toBeNull();
  const activeFilters = screen.getByRole('region', { name: 'Active report filters' });
  expect(activeFilters.textContent).toContain('Namespace: team-a');
  expect(activeFilters.textContent).toContain('Fix availability: Fix reported');
  expect(screen.getByText('1 workload scans, 1 CVE issues')).toBeTruthy();
  expect(screen.getByRole('columnheader', { name: 'CVE ID' })).toBeTruthy();
  expect(screen.queryByText('CVE-2025-1002')).toBeNull();
  fireEvent.click(screen.getByRole('tab', { name: 'Resources' }));
  expect(screen.getByRole('link', { name: 'web' }).getAttribute('href')).toContain(
    '/team-a/app-scan'
  );
  expect(screen.queryByText('other-scan')).toBeNull();
  expect(screen.getAllByRole('columnheader').map(header => header.textContent)).toEqual([
    'Name',
    'Container',
    'Kind',
    'Namespace',
    'Image',
    'CVE',
    'Age',
    'SBOM',
  ]);
  fireEvent.click(screen.getByRole('tab', { name: 'Images' }));
  expect(screen.getByRole('link', { name: 'SBOM' }).getAttribute('href')).toBe(
    '/SBOM/team-a/app-scan'
  );
  expect(screen.getByText('1 image scans')).toBeTruthy();
  expect(screen.getAllByRole('columnheader').map(header => header.textContent)).toEqual([
    'Image',
    'Workloads',
    'Namespaces',
    'Last scan',
    'Vulnerabilities',
    'SBOM',
  ]);

  fireEvent.click(screen.getByRole('button', { name: 'Edit in Overview' }));
  expect(screen.getByRole('combobox', { name: 'Namespace' })).toBeTruthy();
  expect(screen.getByText('team-a', { selector: '.MuiChip-label' })).toBeTruthy();
  fireEvent.click(screen.getByRole('tab', { name: 'Images' }));
  fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(screen.queryByRole('region', { name: 'Active report filters' })).toBeNull();
  fireEvent.click(screen.getByRole('tab', { name: 'Overview' }));
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('3')
  ).toBeTruthy();
});

it('separates no reports, scanned reports with no findings, and filters with no matches', () => {
  clusterList.mockReturnValue(result([]));
  const view = render(<VulnerabilityList />);
  selectOption('Namespace', 'team-a');
  selectOption('Severity', 'Critical');
  expect(screen.getByText('No reports match the selected filters.')).toBeTruthy();

  namespacedList.mockReturnValue(result([report('team-a', 'empty-scan', [])]));
  view.rerender(<VulnerabilityList />);
  expect(screen.getByText('No reports match the selected filters.')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(screen.getByText('No vulnerability findings in the available reports.')).toBeTruthy();
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('0')
  ).toBeTruthy();

  namespacedList.mockReturnValue(result([]));
  view.rerender(<VulnerabilityList />);
  expect(screen.getByText('No reports found.')).toBeTruthy();
});

it('separates authorized cluster findings from namespace findings and preserves their SBOM links', () => {
  const clusterReport = report(undefined, 'cluster-scan', [finding('CVE-2025-1001', 'MEDIUM')]);
  clusterReport.metadata.ownerReferences = [
    {
      apiVersion: 'aquasecurity.github.io/v1alpha1',
      kind: 'ClusterSbomReport',
      controller: true,
      name: 'cluster-sbom',
      uid: '1',
    },
  ];
  clusterList.mockReturnValue(result([clusterReport]));
  render(<VulnerabilityList />);
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('4')
  ).toBeTruthy();
  expect(
    within(screen.getByRole('region', { name: 'Unique vulnerability IDs' })).getByText('2')
  ).toBeTruthy();
  expect(screen.getByText('Cluster-scoped findings')).toBeTruthy();
  selectOption('Namespace', 'Cluster-scoped');
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('1')
  ).toBeTruthy();
  fireEvent.click(screen.getByRole('tab', { name: 'Resources' }));
  expect(screen.getByRole('link', { name: 'web' }).getAttribute('href')).toBe(
    '/Vulnerability Report/-/cluster-scan'
  );
  expect(screen.getByRole('link', { name: 'SBOM' }).getAttribute('href')).toBe(
    '/SBOM/-/cluster-sbom'
  );
  expect(screen.queryByText('app-scan')).toBeNull();
});

it('resets filters on cluster switch and retains the previously selected tab', () => {
  const view = render(<VulnerabilityList />);
  selectOption('Namespace', 'team-a');
  fireEvent.click(screen.getByRole('tab', { name: 'Resources' }));
  useCluster.mockReturnValue('other');
  namespacedList.mockReturnValue(result([report('team-c', 'new-scan', [])], 'other'));
  view.rerender(<VulnerabilityList />);
  expect(screen.getByRole('tab', { name: 'Resources', selected: true })).toBeTruthy();
  expect(screen.queryByRole('region', { name: 'Active report filters' })).toBeNull();
  expect(screen.getByRole('link', { name: 'web' }).getAttribute('href')).toBe(
    '/Vulnerability Report/team-c/new-scan'
  );
});

it('removes revoked namespace rows, totals and options without broadening a selected filter', () => {
  clusterList.mockReturnValue(result([]));
  const teamA = report('team-a', 'app-scan', [finding('CVE-2025-1001', 'HIGH')]);
  const teamB = report('team-b', 'other-scan', [finding('CVE-2025-1002', 'CRITICAL')]);
  const cached = result([teamA, teamB]);
  namespacedList.mockReturnValue(cached);
  const view = render(<VulnerabilityList />);
  selectOption('Namespace', 'team-b');
  expect(
    within(screen.getByRole('region', { name: 'Namespace breakdown' })).getByText('team-b')
  ).toBeTruthy();

  namespacedList.mockReturnValue({
    ...cached,
    errors: [{ status: 403, cluster: 'wl-calico', namespace: 'team-b' }],
  });
  view.rerender(<VulnerabilityList />);
  expect(screen.queryByRole('region', { name: 'Namespace breakdown' })).toBeNull();
  expect(screen.queryByRole('region', { name: 'Total findings' })).toBeNull();
  expect(screen.getByText(/Some selected filters are unavailable/)).toBeTruthy();
  expect(screen.getByText('No reports match the selected filters.')).toBeTruthy();
  const namespaceInput = screen.getByRole('combobox', { name: 'Namespace' });
  fireEvent.mouseDown(namespaceInput);
  expect(within(screen.getByRole('listbox')).queryByRole('option', { name: 'team-b' })).toBeNull();
  fireEvent.keyDown(namespaceInput, { key: 'Escape' });

  fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('1')
  ).toBeTruthy();
  expect(
    within(screen.getByRole('region', { name: 'Namespace breakdown' })).getByText('team-a')
  ).toBeTruthy();
  fireEvent.click(screen.getByRole('tab', { name: 'Resources' }));
  expect(screen.getByRole('link', { name: 'web' })).toBeTruthy();
  expect(
    screen.getAllByRole('link', { name: 'web' }).map(link => link.getAttribute('href'))
  ).toEqual(['/Vulnerability Report/team-a/app-scan']);
});

it('keeps a severity selection active when the last matching finding disappears', () => {
  const view = render(<VulnerabilityList />);
  selectOption('Severity', 'Critical');
  namespacedList.mockReturnValue(
    result([report('team-a', 'app-scan', [finding('CVE-2025-1001', 'HIGH')])])
  );
  view.rerender(<VulnerabilityList />);
  expect(screen.queryByRole('region', { name: 'Total findings' })).toBeNull();
  expect(screen.getByText('No reports match the selected filters.')).toBeTruthy();

  namespacedList.mockReturnValue(
    result([
      report('team-a', 'app-scan', [
        finding('CVE-2025-1001', 'HIGH'),
        finding('CVE-2025-1002', 'CRITICAL'),
      ]),
    ])
  );
  view.rerender(<VulnerabilityList />);
  expect(
    within(screen.getByRole('region', { name: 'Total findings' })).getByText('1')
  ).toBeTruthy();
  expect(
    within(screen.getByRole('region', { name: 'Severity breakdown' })).queryByText('High')
  ).toBeNull();
});

it('renders a non-CVE advisory link from the report links array', () => {
  namespacedList.mockReturnValue(
    result([
      report('team-a', 'app-scan', [
        { ...finding('GHSA-123', 'HIGH'), links: ['https://example.org/advisory'] },
      ]),
    ])
  );
  render(<VulnerabilityList />);
  fireEvent.click(screen.getByRole('tab', { name: 'CVE' }));
  expect(screen.getByRole('link', { name: 'GHSA-123' }).getAttribute('href')).toBe(
    'https://example.org/advisory'
  );
});

it('shows the highest-count namespaces first and lets users expand the chart', () => {
  namespacedList.mockReturnValue(
    result(
      Array.from({ length: 9 }, (_, index) =>
        report(
          `team-${index + 1}`,
          `scan-${index + 1}`,
          Array.from({ length: index + 1 }, () => finding('CVE-2025-1001', 'HIGH'))
        )
      )
    )
  );
  clusterList.mockReturnValue(
    result([report(undefined, 'cluster-scan', [finding('CVE-2025-1002', 'HIGH')])])
  );
  render(<VulnerabilityList />);
  const chart = within(screen.getByRole('region', { name: 'Namespace breakdown' }));
  const firstRow = within(chart.getAllByRole('listitem')[0]);
  expect(firstRow.getByText('team-9')).toBeTruthy();
  expect(firstRow.getByText('9')).toBeTruthy();
  expect(chart.queryByText('team-1')).toBeNull();
  expect(chart.getByText('Cluster-scoped')).toBeTruthy();
  fireEvent.click(chart.getByRole('button', { name: 'Show all 9 namespaces' }));
  expect(chart.getByText('team-1')).toBeTruthy();
  fireEvent.click(chart.getByRole('button', { name: 'Show fewer namespaces' }));
  expect(chart.queryByText('team-1')).toBeNull();
});
