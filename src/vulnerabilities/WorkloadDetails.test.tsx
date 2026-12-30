import { act, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter, Route } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import { VulnerabilityReportDetails } from './WorkloadDetails';

const { clusterRequest, getAuthorization, stream, cancel, useClusterReport } = vi.hoisted(() => ({
  clusterRequest: vi.fn(),
  getAuthorization: vi.fn(),
  stream: vi.fn(),
  cancel: vi.fn(),
  useClusterReport: vi.fn(),
}));
vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  ApiProxy: { clusterRequest, stream },
  Utils: { getCluster: (pathname: string) => pathname.split('/')[2] },
}));
vi.mock('../model', () => ({
  vulnerabilityreportClass: { getAuthorization },
  clustervulnerabilityreportClass: { useApiGet: useClusterReport },
}));
vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  NameValueTable: ({ rows }: { rows: { name: string; value: ReactNode }[] }) => (
    <>
      {rows.map(row => (
        <div key={row.name}>{row.value}</div>
      ))}
    </>
  ),
  SectionBox: ({
    children,
    headerProps,
  }: {
    children: ReactNode;
    headerProps?: { actions?: ReactNode };
  }) => (
    <section>
      {headerProps?.actions}
      {children}
    </section>
  ),
  Table: () => null,
}));

function report(uid = 'first', tag = '1.0') {
  return {
    apiVersion: 'aquasecurity.github.io/v1alpha1',
    kind: 'VulnerabilityReport',
    metadata: {
      name: 'replicaset-web-app',
      namespace: 'team-a',
      resourceVersion: uid,
      uid,
      labels: { 'trivy-operator.container.name': 'app' },
      ownerReferences: [{ uid: 'replica-uid', controller: true }],
    },
    report: {
      registry: { server: 'index.docker.io' },
      artifact: { repository: 'web', tag },
      summary: {},
      vulnerabilities: [],
    },
  };
}

beforeEach(() => {
  vi.resetAllMocks();
  stream.mockReturnValue({ cancel });
  getAuthorization.mockResolvedValue({ status: { allowed: true } });
});

it('clears a deleted report and ignores a late DELETE for a previous UID', async () => {
  clusterRequest.mockResolvedValueOnce(report());
  const view = render(
    <MemoryRouter initialEntries={['/c/workload/trivy/vulnerabilities/team-a/replicaset-web-app']}>
      <Route path="/c/:cluster/trivy/vulnerabilities/:namespace/:name">
        <VulnerabilityReportDetails />
      </Route>
    </MemoryRouter>
  );
  await screen.findByText('web:1.0');
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'Re-scan report' })).toHaveProperty('disabled', false)
  );
  const [, update] = stream.mock.calls[0];
  act(() => update({ type: 'DELETED', object: report() }));
  expect(screen.queryByRole('button', { name: 'Re-scan report' })).toBeNull();
  expect(screen.getByText('This vulnerability report is no longer available.')).toBeTruthy();
  act(() => {
    update({ type: 'ADDED', object: report('replacement', '2.0') });
    update({ type: 'DELETED', object: report() });
  });
  expect(screen.getByText('web:2.0')).toBeTruthy();
  view.unmount();
  expect(cancel).toHaveBeenCalledOnce();
});

it('uses the existing cluster report loader and keeps its original display', () => {
  render(
    <MemoryRouter initialEntries={['/c/workload/trivy/vulnerabilities/-/cluster-scan']}>
      <Route path="/c/:cluster/trivy/vulnerabilities/:namespace/:name">
        <VulnerabilityReportDetails />
      </Route>
    </MemoryRouter>
  );
  expect(screen.queryByRole('progressbar')).toBeNull();
  const [load, name, namespace, onError, options] = useClusterReport.mock.calls[0];
  expect([name, namespace, onError, options]).toEqual([
    'cluster-scan',
    undefined,
    undefined,
    { cluster: 'workload' },
  ]);
  const clusterReport = report();
  delete clusterReport.metadata.namespace;
  act(() => load({ jsonData: { ...clusterReport, kind: 'ClusterVulnerabilityReport' } }));
  expect(screen.getByText('web:1.0')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Re-scan report' })).toBeNull();
  expect(clusterRequest).not.toHaveBeenCalled();
});
