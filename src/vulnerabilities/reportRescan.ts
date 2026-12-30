import { ApiProxy } from '@kinvolk/headlamp-plugin/lib';
import { useSyncExternalStore } from 'react';
import { vulnerabilityreportClass } from '../model';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';

export const reportTtlAnnotation = 'trivy-operator.aquasecurity.github.io/report-ttl';
const rescanTtl = '1s';
const waitTimeout = 5 * 60_000;
const requestTimeout = 10_000;
const containerLabel = 'trivy-operator.container.name';
const apiGroup = 'aquasecurity.github.io';
const resource = 'vulnerabilityreports';

type ReportLocation = {
  cluster: string;
  namespace: string;
  name: string;
  version: string;
  path: string;
  key: string;
};

export type RescanOperation = { original: VulnerabilityReport; location: ReportLocation } & (
  | { phase: 'submitting' }
  | { phase: 'waiting'; uncertain?: boolean }
  | { phase: 'completed'; replacement: VulnerabilityReport }
  | { phase: 'error'; message: string; refreshable: boolean }
  | { phase: 'refreshing' }
  | { phase: 'refreshed'; current?: VulnerabilityReport }
);

let operations = new Map<string, RescanOperation>();
const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useReportRescans() {
  return useSyncExternalStore(subscribe, () => operations);
}

export function reportKey(cluster: string, namespace: string, name: string) {
  return JSON.stringify([cluster, namespace, name]);
}

export function reportLocation(cluster: string, report: VulnerabilityReport) {
  const { namespace, name } = report.metadata;
  const [group, version] = (report.apiVersion ?? '').split('/');
  if (
    !cluster ||
    !namespace ||
    !name ||
    group !== apiGroup ||
    !version ||
    report.kind !== 'VulnerabilityReport'
  ) {
    return undefined;
  }
  const path = `${reportCollectionPath(version, namespace)}/${encodeURIComponent(name)}`;
  return { cluster, namespace, name, version, path, key: reportKey(cluster, namespace, name) };
}

export function reportCollectionPath(version: string, namespace: string) {
  return `/apis/${apiGroup}/${encodeURIComponent(version)}/namespaces/${encodeURIComponent(
    namespace
  )}/${resource}`;
}

export function reportOwner(report: VulnerabilityReport) {
  return report.metadata.ownerReferences?.find(reference => reference.controller);
}

export function reportContainer(report: VulnerabilityReport) {
  return report.metadata.labels?.[containerLabel];
}

export function canRescanReport(report: VulnerabilityReport) {
  return Boolean(
    report.metadata.uid &&
      report.metadata.resourceVersion &&
      !report.metadata.deletionTimestamp &&
      reportOwner(report)?.uid &&
      reportContainer(report)
  );
}

export async function checkRescanPermission(
  cluster: string,
  namespace: string,
  name: string,
  version: string
) {
  const result = await vulnerabilityreportClass.getAuthorization(
    'patch',
    { group: apiGroup, version, resource, namespace, name },
    cluster
  );
  if (result?.status?.allowed === true) return true;
  if (result?.status?.allowed === false && !result.status.evaluationError) return false;
  throw new Error('Permission check did not return a decision.');
}

export function isRescanPending(operation?: RescanOperation) {
  return (
    operation?.phase === 'submitting' ||
    operation?.phase === 'waiting' ||
    operation?.phase === 'refreshing'
  );
}

export function updatedReport(operation?: RescanOperation) {
  if (operation?.phase === 'completed') return operation.replacement;
  if (operation?.phase === 'refreshed') return operation.current;
}

export function refreshedReport(
  report: VulnerabilityReport | undefined,
  operation?: RescanOperation
) {
  if (!operation || (operation.phase !== 'completed' && operation.phase !== 'refreshed'))
    return report;
  if (report && report.metadata.uid !== operation.original.metadata.uid) return report;
  const updated = updatedReport(operation);
  // Keep a live update already observed by the list or watch. resourceVersion is opaque.
  if (
    report &&
    updated?.metadata.uid === report.metadata.uid &&
    report.metadata.resourceVersion !== operation.original.metadata.resourceVersion
  )
    return report;
  return updated;
}

function publish(operation: RescanOperation) {
  const { key } = operation.location;
  operations = new Map(operations).set(key, operation);
  listeners.forEach(listener => listener());
  if (!isRescanPending(operation)) {
    setTimeout(() => {
      if (operations.get(key) !== operation) return;
      operations = new Map(operations);
      operations.delete(key);
      listeners.forEach(listener => listener());
    }, waitTimeout);
  }
}

function patchOperations(report: VulnerabilityReport) {
  const { uid, resourceVersion, annotations } = report.metadata;
  return [
    { op: 'test', path: '/metadata/uid', value: uid },
    { op: 'test', path: '/metadata/resourceVersion', value: resourceVersion },
    annotations
      ? {
          op: 'add',
          path: `/metadata/annotations/${reportTtlAnnotation.replace('/', '~1')}`,
          value: rescanTtl,
        }
      : { op: 'add', path: '/metadata/annotations', value: { [reportTtlAnnotation]: rescanTtl } },
  ];
}

export function readReport(
  cluster: string,
  path: string,
  timeout = requestTimeout
): Promise<VulnerabilityReport> {
  return ApiProxy.clusterRequest(path, {
    cluster,
    timeout,
    autoLogoutOnAuthError: false,
  });
}

export function statusOf(error: unknown) {
  return (error as { status?: number } | undefined)?.status;
}

export function reportAccessDenied(status?: number) {
  return status === 401 || status === 403;
}

function isTransient(status?: number) {
  return !status || status === 408 || status >= 500;
}

function sameReportOwner(original: VulnerabilityReport, candidate: VulnerabilityReport) {
  const owner = reportOwner(original);
  const replacementOwner = reportOwner(candidate);
  return (
    candidate.kind === original.kind &&
    candidate.metadata.namespace === original.metadata.namespace &&
    candidate.metadata.name === original.metadata.name &&
    !!owner &&
    replacementOwner?.uid === owner.uid &&
    replacementOwner.kind === owner.kind &&
    replacementOwner.name === owner.name &&
    reportContainer(candidate) === reportContainer(original)
  );
}

export async function refreshRescanReport(operation: RescanOperation) {
  const { location, original } = operation;
  if (operation.phase !== 'error' || operations.get(location.key) !== operation) return;
  const entry = { location, original };
  publish({ ...entry, phase: 'refreshing' });
  try {
    const current = await readReport(location.cluster, location.path);
    if (!sameReportOwner(original, current)) {
      return publish({ ...entry, phase: 'refreshed' });
    }
    publish({
      ...entry,
      phase: 'refreshed',
      current: current.metadata.deletionTimestamp ? undefined : current,
    });
  } catch (error) {
    const status = statusOf(error);
    if (status === 404) return publish({ ...entry, phase: 'refreshed' });
    publish({
      ...operation,
      message: reportAccessDenied(status)
        ? 'Access denied when refreshing the report.'
        : 'Could not refresh the report. Try again.',
      refreshable: true,
    });
  }
}

export async function startRescan(cluster: string, original: VulnerabilityReport) {
  const location = reportLocation(cluster, original);
  if (!location || !canRescanReport(original)) return;
  const previous = operations.get(location.key);
  if (isRescanPending(previous)) return;
  if (
    previous?.original.metadata.uid === original.metadata.uid &&
    ((previous?.phase === 'error' &&
      previous.refreshable &&
      previous.original.metadata.resourceVersion === original.metadata.resourceVersion) ||
      refreshedReport(original, previous) !== original)
  )
    return;

  const entry = { location, original };
  const fail = (message: string, refreshable = true) =>
    publish({ ...entry, phase: 'error', message, refreshable });
  publish({ ...entry, phase: 'submitting' });

  let uncertain = false;
  if (original.metadata.annotations?.[reportTtlAnnotation] !== rescanTtl) {
    try {
      await ApiProxy.clusterRequest(location.path, {
        cluster,
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json-patch+json' },
        body: JSON.stringify(patchOperations(original)),
        timeout: requestTimeout,
        autoLogoutOnAuthError: false,
      });
    } catch (error) {
      const status = statusOf(error);
      if (status === 401 || status === 403) {
        return fail('Access denied when requesting a rescan for this report.', false);
      }
      if (status === 404) {
        return fail('This report is no longer available. Refresh to find the current report.');
      }
      if (status === 409 || status === 422) {
        try {
          const current = await readReport(cluster, location.path);
          if (current.metadata.uid !== original.metadata.uid) {
            return fail('This report was replaced. Refresh to review the current report.');
          }
          if (current.metadata.annotations?.[reportTtlAnnotation] !== rescanTtl) {
            return fail(
              current.metadata.resourceVersion !== original.metadata.resourceVersion
                ? 'This report changed. Refresh before requesting a rescan.'
                : 'Kubernetes rejected the report update.'
            );
          }
        } catch (readError) {
          const readStatus = statusOf(readError);
          if (readStatus === 401 || readStatus === 403) {
            return fail('Access denied when checking the current report.');
          }
          if (readStatus === 404) {
            return fail('This report is no longer available. Refresh to find the current report.');
          }
          return fail('Could not verify the report after Kubernetes rejected the update.');
        }
      } else if (status === 429) {
        return fail('Kubernetes is throttling requests. Try again shortly.', false);
      } else if (isTransient(status)) {
        uncertain = true;
      } else {
        return fail('Could not request a rescan for this report.');
      }
    }
  }

  publish({ ...entry, phase: 'waiting', uncertain });
  const deadline = Date.now() + waitTimeout;
  let interval = 2_000;
  while (Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, Math.min(interval, deadline - Date.now())));
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    try {
      const replacement = await readReport(
        cluster,
        location.path,
        Math.min(remaining, requestTimeout)
      );
      if (
        replacement.metadata.uid &&
        replacement.metadata.uid !== original.metadata.uid &&
        !replacement.metadata.deletionTimestamp
      ) {
        if (!sameReportOwner(original, replacement)) {
          return fail(
            'A different workload or container now owns this report. Refresh to review it.'
          );
        }
        if (replacement.report?.summary)
          return publish({ ...entry, phase: 'completed', replacement });
      }
    } catch (error) {
      const status = statusOf(error);
      if (reportAccessDenied(status)) return fail('Access denied when reading the report.');
      if (status !== 404 && status !== 429 && !isTransient(status))
        return fail('Could not read the replacement report.');
    }
    interval = Math.min(interval * 2, 10_000);
  }
  fail(
    'No replacement report arrived before the wait timed out. Refresh to check for a new report.'
  );
}
