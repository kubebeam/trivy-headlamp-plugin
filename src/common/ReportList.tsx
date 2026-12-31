import { K8s } from '@kinvolk/headlamp-plugin/lib';
import { EmptyContent, Loader } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import type { KubeObjectClass } from '@kinvolk/headlamp-plugin/lib/lib/k8s/cluster';
import { Alert, Stack } from '@mui/material';
import type { ReactNode } from 'react';
import { useMemo } from 'react';

type ListError = { status?: number; cluster?: string; namespace?: string };
type ListResult = Pick<
  ReturnType<KubeObjectClass['useList']>,
  'items' | 'errors' | 'isLoading' | 'isFetching'
> & {
  clusterResults?: Record<string, { isLoading: boolean }>;
};
type ReportClass = {
  useList: (options: { cluster?: string }) => ListResult;
};

export function useReportList<Report>(
  reportClass: ReportClass,
  scope: 'namespaced' | 'cluster-scoped'
) {
  const cluster = K8s.useCluster() ?? undefined;
  // Headlamp keeps a separate list per allowed namespace and skips namespaced
  // requests when the configured namespace restriction resolves to no matches.
  const { items, errors, clusterResults, isLoading, isFetching } = reportClass.useList({ cluster });
  const reports = useMemo(() => {
    const denied = (errors ?? []).filter(
      error =>
        (!error.cluster || !cluster || error.cluster === cluster) &&
        (error.status === 401 || error.status === 403)
    );
    // A failed refetch can return cached items alongside its error.
    if (
      denied.some(error => error.status === 401 || scope === 'cluster-scoped' || !error.namespace)
    ) {
      return [];
    }
    const deniedNamespaces = new Set(denied.map(error => error.namespace));
    return (items ?? [])
      .filter(
        object =>
          deniedNamespaces.size === 0 || !deniedNamespaces.has(object.jsonData.metadata?.namespace)
      )
      .map(object => object.jsonData as Report);
  }, [items, errors, cluster, scope]);
  const availableLists = Object.values(clusterResults ?? {});
  const messages = Array.from(new Set((errors ?? []).map(error => reportListError(error, scope))));
  const permissionDenied = errors?.some(error => error.status === 401 || error.status === 403);
  const hasResults = reports.length > 0 || (availableLists.length > 0 && !permissionDenied);

  return {
    reports,
    hasResults,
    loading:
      availableLists.some(list => list.isLoading) ||
      (!availableLists.length && (isLoading || isFetching)),
    errors: messages,
  };
}

export function useCombinedReportList<Report>(
  namespacedClass: ReportClass,
  clusterClass: ReportClass
) {
  const namespaced = useReportList<Report>(namespacedClass, 'namespaced');
  const cluster = useReportList<Report>(clusterClass, 'cluster-scoped');

  return {
    reports: [...cluster.reports, ...namespaced.reports],
    hasResults: cluster.hasResults || namespaced.hasResults,
    loading: cluster.loading || namespaced.loading,
    errors: [...namespaced.errors, ...cluster.errors],
  };
}

function reportListError(error: ListError, scope: 'namespaced' | 'cluster-scoped') {
  if (error.status === 401) return 'Sign in again to load Trivy reports.';
  if (error.status === 403) {
    if (scope === 'namespaced') {
      return 'Access denied when listing namespaced reports. If your access is limited to specific namespaces, set Allowed namespaces in the Headlamp cluster settings.';
    }
    return 'You do not have permission to list cluster-scoped reports.';
  }
  if (error.status === 404) {
    return `The API for ${scope} reports is unavailable.`;
  }
  return `Could not load ${scope} reports.`;
}

export function ReportListContent({
  result,
  children,
}: {
  result: ReturnType<typeof useReportList>;
  children: ReactNode;
}) {
  const { reports, hasResults, loading, errors } = result;

  return (
    <Stack spacing={2}>
      {errors.length > 0 && (
        <Alert severity={hasResults ? 'warning' : 'error'}>
          {hasResults && 'Showing results from report requests that succeeded. '}
          {errors.join(' ')}
        </Alert>
      )}
      {loading && <Loader title="Loading Trivy reports" size={24} />}
      {reports.length > 0 && children}
      {!loading && reports.length === 0 && (hasResults || errors.length === 0) && (
        <EmptyContent>
          {errors.length > 0 ? 'No reports in the available scope.' : 'No reports found.'}
        </EmptyContent>
      )}
    </Stack>
  );
}
