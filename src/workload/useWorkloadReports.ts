import { K8s } from '@kinvolk/headlamp-plugin/lib';
import type { KubeObjectClass } from '@kinvolk/headlamp-plugin/lib/lib/k8s/cluster';
import { configauditreportClass, vulnerabilityreportClass } from '../model';
import type { ConfigAuditReport } from '../types/ConfigAuditReport';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';
import {
  isRescanPending,
  refreshedReport,
  reportOwner,
  useReportRescans,
} from '../vulnerabilities/reportRescan';
import type { CronJob, Deployment, Job, ReportOwner, Workload } from './reportMatching';
import {
  containerFindings,
  failedChecks,
  reportSelector,
  reportsForOwner,
  workloadContainers,
} from './reportMatching';

type ListResult = ReturnType<KubeObjectClass['useList']>;

export type ReportIssue = { label: string; message: string };

export function listIssue(
  result: ListResult,
  cluster: string,
  subject: string
): ReportIssue | undefined {
  const error = result.error ?? result.errors?.[0];
  if (error?.status === 403)
    return { label: 'Access denied', message: `Access denied when listing ${subject}.` };
  if (error?.status === 404)
    return { label: 'API unavailable', message: `The API for ${subject} is unavailable.` };
  if (error) return { label: 'Unavailable', message: `Could not load ${subject}.` };
  if (result.isLoading || (result.isFetching && !result.clusterResults?.[cluster])) {
    return { label: 'Loading…', message: `Loading ${subject}…` };
  }
  if (!result.clusterResults?.[cluster] && result.items?.length === 0) {
    return {
      label: 'Namespace restricted',
      message: 'This namespace is outside the configured Headlamp namespace scope.',
    };
  }
  return undefined;
}

export function useDeploymentReplicaSets(
  deployment: Deployment,
  cluster: string,
  namespace: string
) {
  const labelSelector = Object.entries(deployment.spec.selector?.matchLabels ?? {})
    .map(([key, value]) => `${key}=${value}`)
    .join(',');
  return K8s.ResourceClasses.ReplicaSet.useList({ cluster, namespace, labelSelector });
}

export function useBatchOwner<Kind extends 'Job' | 'CronJob'>(
  kind: Kind,
  owner: ReportOwner,
  cluster: string,
  namespace: string
) {
  // A name-filtered list retains the Headlamp namespace restriction and
  // watches for deletion or replacement of the owner.
  const resourceClass: KubeObjectClass = K8s.ResourceClasses[kind];
  const result = resourceClass.useList({
    cluster,
    namespace,
    fieldSelector: `metadata.name=${owner.name}`,
  });
  const issue = listIssue(result, cluster, `${kind} owners`);
  const resource = result.items
    ?.map(item => item.jsonData as Extract<Job | CronJob, { kind: Kind }>)
    .find(
      item =>
        item.kind === kind &&
        item.metadata.namespace === namespace &&
        item.metadata.name === owner.name &&
        item.metadata.uid === owner.uid
    );
  return { resource, issue };
}

export function useWorkloadReports(
  workload: Workload,
  owner: ReportOwner,
  cluster: string,
  namespace: string
) {
  const options = { cluster, namespace, labelSelector: reportSelector(owner) };
  const vulnerabilities = vulnerabilityreportClass.useList(options);
  const audits = configauditreportClass.useList(options);
  const operations = useReportRescans();
  const vulnerabilityIssue = listIssue(vulnerabilities, cluster, 'vulnerability reports');
  const configIssue = listIssue(audits, cluster, 'configuration audit reports');

  const listedReports: VulnerabilityReport[] = (
    vulnerabilityIssue ? [] : vulnerabilities.items ?? []
  ).map(item => item.jsonData);
  const observedNames = new Set(listedReports.map(report => report.metadata.name));
  const vulnerabilityReports = reportsForOwner(listedReports, owner, namespace);
  const rescans = vulnerabilityIssue
    ? []
    : [...operations.values()].filter(operation => {
        const source = reportOwner(operation.original);
        return (
          operation.location.cluster === cluster &&
          operation.location.namespace === namespace &&
          source?.uid === owner.uid &&
          source.kind === owner.kind
        );
      });
  const reportsByName = new Map(vulnerabilityReports.map(report => [report.metadata.name, report]));
  for (const operation of rescans) {
    const { name } = operation.location;
    const listed = reportsByName.get(name);
    // A same-name report for another owner supersedes our previous snapshot.
    if (!listed && observedNames.has(name)) continue;
    const report = refreshedReport(
      listed ?? (isRescanPending(operation) ? operation.original : undefined),
      operation
    );
    if (report) reportsByName.set(name, report);
    else reportsByName.delete(name);
  }
  const configReports = reportsForOwner<ConfigAuditReport>(
    (configIssue ? [] : audits.items ?? []).map(item => item.jsonData),
    owner,
    namespace
  );
  // The Operator hashes its typed Pod spec. The workload JSON does not
  // expose that hash, so this is only the last report for the owner UID.
  const lastConfigReport = configReports.sort(
    (a, b) =>
      (b.report.updateTimestamp ?? '').localeCompare(a.report.updateTimestamp ?? '') ||
      a.metadata.name.localeCompare(b.metadata.name)
  )[0];
  return {
    containers: containerFindings(
      workloadContainers(workload),
      [...reportsByName.values()],
      workload.kind === 'Pod'
    ),
    cluster,
    rescans,
    vulnerabilityIssue,
    configIssue,
    lastConfigReport,
    checks: failedChecks(lastConfigReport),
  };
}
