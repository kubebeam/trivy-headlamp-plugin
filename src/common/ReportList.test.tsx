import type { KubeObject } from '@kinvolk/headlamp-plugin/lib/lib/k8s/cluster';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ReportListContent, useCombinedReportList, useReportList } from './ReportList';

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  K8s: { useCluster: () => 'wl-calico' },
}));

vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  EmptyContent: ({ children }) => <div>{children}</div>,
  Loader: ({ title }) => <div role="progressbar" aria-label={title} />,
}));

type UseList = Parameters<typeof useReportList>[0]['useList'];

const pendingList: ReturnType<UseList> = {
  items: null,
  errors: null,
  isLoading: false,
  isFetching: true,
};

function listError(status: number) {
  return Object.assign(new Error(`List failed (${status})`), { status });
}

function makeReportSource(refresh: () => void) {
  const useList = vi.fn<UseList>().mockReturnValue(pendingList);
  function setResult(result: Partial<ReturnType<UseList>>) {
    useList.mockReturnValue({ ...pendingList, ...result });
    refresh();
  }
  return {
    useList,
    setResult,
    succeed(names: string[] = [], errors: number[] = [], namespacePending = false) {
      setResult({
        items: names.map(name => ({ jsonData: { name } } as KubeObject)),
        clusterResults: { 'wl-calico': { isLoading: namespacePending } },
        errors: errors.map(status => Object.assign(listError(status), { namespace: 'denied' })),
        isFetching: namespacePending,
      });
    },
    fail(status: number) {
      setResult({
        items: [],
        errors: [listError(status)],
        isFetching: false,
      });
    },
  };
}

function renderReports(scope?: 'namespaced' | 'cluster-scoped') {
  const page = () => (scope ? <SingleReportList /> : <ReportList />);
  const refresh = () => screenView.rerender(page());
  const namespaced = makeReportSource(refresh);
  const cluster = makeReportSource(refresh);

  function ReportList() {
    const result = useCombinedReportList<{ name: string }>(namespaced, cluster);
    return <ReportRows result={result} />;
  }

  function SingleReportList() {
    const result = useReportList<{ name: string }>(namespaced, scope);
    return <ReportRows result={result} />;
  }

  const screenView = render(page());
  return { namespaced, cluster };
}

function ReportRows({ result }: { result: ReturnType<typeof useReportList<{ name: string }>> }) {
  return (
    <ReportListContent result={result}>
      <ul>
        {result.reports.map(({ name }) => (
          <li key={name}>{name}</li>
        ))}
      </ul>
    </ReportListContent>
  );
}

describe('combined Trivy report lists', () => {
  it.each([403, 404])('keeps namespace reports visible after a cluster %s', status => {
    const { namespaced, cluster } = renderReports();

    expect(screen.getByRole('progressbar')).toBeTruthy();
    namespaced.succeed(['team-a-report']);
    expect(screen.getByText('team-a-report')).toBeTruthy();

    cluster.fail(status);
    expect(screen.getByText('team-a-report')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('requests that succeeded');
    expect(screen.queryByRole('progressbar')).toBeNull();
  });

  it('merges successful lists', () => {
    const { namespaced, cluster } = renderReports();
    cluster.succeed(['cluster-report']);
    namespaced.succeed(['team-a-report']);
    expect(screen.getAllByRole('listitem').map(item => item.textContent)).toEqual([
      'cluster-report',
      'team-a-report',
    ]);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows an empty state after both lists succeed without reports', () => {
    const { namespaced, cluster } = renderReports();
    namespaced.succeed();
    cluster.succeed();
    expect(screen.getByText('No reports found.')).toBeTruthy();
  });

  it('points a user with denied namespaced access to Headlamp settings', () => {
    const { namespaced, cluster } = renderReports();
    namespaced.fail(403);
    cluster.fail(403);
    expect(screen.getByRole('alert').textContent).toContain('Allowed namespaces');
    expect(screen.queryByText('No reports found.')).toBeNull();
  });

  it('keeps authorized cluster reports visible when namespaced access is denied', () => {
    const { namespaced, cluster } = renderReports();
    namespaced.fail(403);
    cluster.succeed(['cluster-report']);
    expect(screen.getByText('cluster-report')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('Allowed namespaces');
  });

  it('shows the cluster access error when there were no eligible namespaces to query', () => {
    const { namespaced, cluster } = renderReports();
    namespaced.setResult({ items: [], isFetching: false });
    cluster.fail(403);

    expect(screen.getByRole('alert').textContent).toContain('permission to list cluster-scoped');
    expect(screen.getByRole('alert').textContent).not.toContain('requests that succeeded');
    expect(screen.queryByText('No reports found.')).toBeNull();
  });

  it('retains a partial error when another namespace succeeds later', () => {
    const { namespaced, cluster } = renderReports();
    namespaced.fail(403);
    cluster.succeed();
    namespaced.succeed(['team-a-report'], [403]);
    expect(screen.getByText('team-a-report')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toContain('Access denied');
  });
});

describe('single Trivy report lists', () => {
  it('distinguishes a forbidden cluster list from an empty list', () => {
    const source = renderReports('cluster-scoped').namespaced;
    expect(screen.getByRole('progressbar')).toBeTruthy();
    source.fail(403);
    expect(screen.getByRole('alert').textContent).toContain('permission to list cluster-scoped');
    expect(screen.queryByText('No reports found.')).toBeNull();
  });

  it('shows an empty state after a single successful list', () => {
    renderReports('cluster-scoped').namespaced.succeed();
    expect(screen.getByText('No reports found.')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('explains when a namespaced report API is unavailable', () => {
    renderReports('namespaced').namespaced.fail(404);
    expect(screen.getByRole('alert').textContent).toContain('namespaced reports is unavailable');
  });

  it('shows namespaced reports alongside a partial access warning', () => {
    const source = renderReports('namespaced').namespaced;
    source.succeed(['team-a-report'], [403, 403]);
    expect(screen.getByText('team-a-report')).toBeTruthy();
    expect(screen.getByRole('alert').textContent.match(/Access denied/g)).toHaveLength(1);
  });

  it('removes cached cluster-scoped results when access is revoked', () => {
    const { namespaced, cluster } = renderReports();
    namespaced.succeed(['team-a-report']);
    cluster.succeed(['cluster-report']);
    expect(screen.getByText('cluster-report')).toBeTruthy();
    cluster.setResult({
      items: [{ jsonData: { name: 'cluster-report' } } as KubeObject],
      errors: [listError(403)],
      clusterResults: { 'wl-calico': { isLoading: false } },
      isFetching: false,
    });
    expect(screen.queryByText('cluster-report')).toBeNull();
    expect(screen.getByText('team-a-report')).toBeTruthy();
  });

  it.each([401, 403])('removes all cached namespaced results after an unscoped %s', status => {
    const { namespaced } = renderReports('namespaced');
    namespaced.succeed(['team-a-report']);
    namespaced.setResult({
      items: [
        { jsonData: { name: 'team-a-report', metadata: { namespace: 'team-a' } } } as KubeObject,
      ],
      errors: [listError(status)],
      clusterResults: { 'wl-calico': { isLoading: false } },
      isFetching: false,
    });
    expect(screen.queryByText('team-a-report')).toBeNull();
    expect(screen.getByRole('alert').textContent).not.toContain('requests that succeeded');
  });

  it('uses the active cluster and leaves namespace selection to Headlamp', () => {
    const { namespaced } = renderReports('namespaced');
    expect(namespaced.useList).toHaveBeenCalledWith({ cluster: 'wl-calico' });
  });

  it('combines namespace results as they arrive and keeps other rows on updates', () => {
    const { namespaced } = renderReports('namespaced');
    namespaced.succeed(['team-a-report'], [], true);
    expect(screen.getByText('team-a-report')).toBeTruthy();
    expect(screen.getByRole('progressbar')).toBeTruthy();

    namespaced.succeed(['team-a-report', 'team-b-report']);
    expect(screen.getAllByRole('listitem')).toHaveLength(2);
    expect(screen.queryByRole('progressbar')).toBeNull();

    namespaced.succeed(['team-a-updated', 'team-b-report']);
    expect(screen.getByText('team-a-updated')).toBeTruthy();
    expect(screen.getByText('team-b-report')).toBeTruthy();
    expect(screen.queryByText('team-a-report')).toBeNull();
  });

  it('clears rows when Headlamp narrows the namespace scope to no matches', () => {
    const { namespaced } = renderReports('namespaced');
    namespaced.succeed(['team-a-report']);
    namespaced.setResult({ items: [], isFetching: false });

    expect(screen.queryByText('team-a-report')).toBeNull();
    expect(screen.getByText('No reports found.')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByRole('progressbar')).toBeNull();
  });
});
