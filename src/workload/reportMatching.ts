import type { ConfigAuditReport } from '../types/ConfigAuditReport';
import type { ObjectMeta } from '../types/ObjectMeta';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';

export type Container = { name: string; image: string; init?: boolean; imageID?: string };
type PodSpec = { containers: Container[]; initContainers?: Container[] };
type PodTemplate = { metadata?: { labels?: Record<string, string> }; spec: PodSpec };
type WorkloadMetadata = Pick<
  ObjectMeta,
  'name' | 'namespace' | 'uid' | 'annotations' | 'ownerReferences'
>;
export const workloadApiVersions = {
  Pod: 'v1',
  Deployment: 'apps/v1',
  DaemonSet: 'apps/v1',
  StatefulSet: 'apps/v1',
  ReplicaSet: 'apps/v1',
  Job: 'batch/v1',
  CronJob: 'batch/v1',
} as const;

type TemplateKind = 'Deployment' | 'DaemonSet' | 'StatefulSet' | 'ReplicaSet' | 'Job';
type TemplateWorkload<Kind extends TemplateKind> = {
  kind: Kind;
  metadata: WorkloadMetadata;
  spec: { template: PodTemplate };
};
export type Deployment = TemplateWorkload<'Deployment'> & {
  spec: { selector?: { matchLabels?: Record<string, string> } };
};
export type Job = TemplateWorkload<'Job'>;
export type CronJob = {
  kind: 'CronJob';
  metadata: WorkloadMetadata;
  spec: { jobTemplate: { spec: { template: PodTemplate } } };
};
export type Workload =
  | Deployment
  | Job
  | CronJob
  | TemplateWorkload<'DaemonSet' | 'StatefulSet' | 'ReplicaSet'>
  | {
      kind: 'Pod';
      metadata: WorkloadMetadata;
      spec: PodSpec;
      status?: {
        containerStatuses?: Pick<Container, 'name' | 'imageID'>[];
        initContainerStatuses?: Pick<Container, 'name' | 'imageID'>[];
      };
    };
type ReplicaSet = { metadata: WorkloadMetadata; spec: { template: PodTemplate } };

export type ReportOwner = { kind: string; name: string; uid: string };

const revisionAnnotation = 'deployment.kubernetes.io/revision';
const resourceKindLabel = 'trivy-operator.resource.kind';
const resourceNameLabel = 'trivy-operator.resource.name';
const containerLabel = 'trivy-operator.container.name';

export function controllerOf(metadata: WorkloadMetadata) {
  return metadata.ownerReferences?.find(reference => reference.controller);
}

export function getReportOwner(workload: Workload): ReportOwner {
  if (workload.kind === 'Pod') {
    const controller = controllerOf(workload.metadata);
    if (controller && ['ReplicaSet', 'DaemonSet', 'StatefulSet', 'Job'].includes(controller.kind)) {
      return controller;
    }
  }

  return { kind: workload.kind, name: workload.metadata.name, uid: workload.metadata.uid };
}

function stableKey(object: unknown) {
  // Kubernetes objects may serialize fields in a different order.
  return JSON.stringify(object, (_key, value: unknown) => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)));
  });
}

export function isCurrentCronJobTemplate(job: Job, cronJob: CronJob) {
  // The controllers add Job-specific labels to the Pod template. Trivy scans
  // the CronJob's Pod spec, so compare the specs without those labels.
  return (
    stableKey(job.spec.template.spec) === stableKey(cronJob.spec.jobTemplate.spec.template.spec)
  );
}

function templateKey(template: PodTemplate) {
  const labels = { ...template.metadata?.labels };
  delete labels['pod-template-hash'];
  const metadata = { ...template.metadata, labels };
  // Empty metadata collections and Kubernetes server-only serialization fields
  // do not change the controller's pod template identity.
  const normalized = Object.fromEntries(
    Object.entries(metadata).filter(
      ([key, value]) =>
        key !== 'creationTimestamp' &&
        value !== null &&
        value !== undefined &&
        Object.keys(value).length > 0
    )
  );
  return stableKey({ metadata: normalized, spec: template.spec });
}

export function findCurrentReplicaSet(
  deployment: Deployment,
  replicaSets: ReplicaSet[]
): ReportOwner | undefined {
  const expectedTemplate = templateKey(deployment.spec.template);
  const candidates = replicaSets.filter(replicaSet => {
    const controller = controllerOf(replicaSet.metadata);
    return (
      replicaSet.metadata.namespace === deployment.metadata.namespace &&
      controller?.kind === 'Deployment' &&
      controller.uid === deployment.metadata.uid &&
      templateKey(replicaSet.spec.template) === expectedTemplate
    );
  });
  const revision = deployment.metadata.annotations?.[revisionAnnotation];
  const revisionMatches = candidates.filter(
    candidate => revision && candidate.metadata.annotations?.[revisionAnnotation] === revision
  );
  const selected =
    candidates.length === 1
      ? candidates[0]
      : revisionMatches.length === 1
      ? revisionMatches[0]
      : undefined;
  if (!selected?.metadata.uid) return undefined;
  return { kind: 'ReplicaSet', name: selected.metadata.name, uid: selected.metadata.uid };
}

export function reportSelector(owner: ReportOwner) {
  // Long resource names use a different Trivy label. The UID check below
  // also applies when only the kind can be used to narrow the list.
  return owner.name.length <= 63
    ? `${resourceKindLabel}=${owner.kind},${resourceNameLabel}=${owner.name}`
    : `${resourceKindLabel}=${owner.kind}`;
}

export function reportsForOwner<T extends { metadata: ObjectMeta }>(
  reports: T[],
  owner: ReportOwner,
  namespace: string
) {
  return reports.filter(report => {
    const reference = controllerOf(report.metadata);
    return (
      report.metadata.namespace === namespace &&
      reference?.uid === owner.uid &&
      reference.kind === owner.kind
    );
  });
}

export function workloadContainers(workload: Workload): Container[] {
  const spec =
    workload.kind === 'Pod'
      ? workload.spec
      : workload.kind === 'CronJob'
      ? workload.spec.jobTemplate.spec.template.spec
      : workload.spec.template.spec;
  const status = workload.kind === 'Pod' ? workload.status : undefined;
  const images = new Map(
    [...(status?.containerStatuses ?? []), ...(status?.initContainerStatuses ?? [])].map(
      container => [container.name, container.imageID]
    )
  );
  return [
    ...(spec.containers ?? []),
    ...(spec.initContainers ?? []).map(container => ({ ...container, init: true })),
  ].map(container => ({ ...container, imageID: images.get(container.name) }));
}

function parseImage(image: string, implicitTag?: string) {
  const [reference, digest] = image.replace(/^docker-pullable:\/\//, '').split('@');
  const tagSeparator = reference.lastIndexOf(':');
  const hasTag = tagSeparator > reference.lastIndexOf('/');
  const path = hasTag ? reference.slice(0, tagSeparator) : reference;
  const parts = path.split('/');
  const first = parts[0];
  const registry =
    parts.length > 1 && (/[.:]/.test(first) || first === 'localhost') ? parts.shift() : 'docker.io';
  const host = /^(index\.docker\.io|registry-1\.docker\.io)$/.test(registry)
    ? 'docker.io'
    : registry;
  if (host === 'docker.io' && parts.length === 1) parts.unshift('library');
  return {
    repository: `${host}/${parts.join('/')}`,
    tag: hasTag ? reference.slice(tagSeparator + 1) : implicitTag,
    digest,
  };
}

export function scannedImage({ report }: VulnerabilityReport) {
  const { artifact, registry } = report;
  const repository = artifact?.repository;
  if (!repository) return undefined;
  const server = registry?.server?.replace(/^https?:\/\//, '').replace(/\/$/, '');
  const explicitRegistry =
    repository.includes('/') &&
    (/[.:]/.test(repository.split('/')[0]) || repository.startsWith('localhost/'));
  const reference = server && !explicitRegistry ? `${server}/${repository}` : repository;
  const image = parseImage(reference, artifact.tag || undefined);
  return { ...image, digest: artifact.digest || image.digest };
}

type ImageMatch = 'matched' | 'tag-only';

function matchImage(
  container: Container,
  report: VulnerabilityReport,
  requireDigest: boolean
): ImageMatch | undefined {
  const scanned = scannedImage(report);
  if (!scanned) return undefined;
  const expected = parseImage(
    container.image,
    container.image.includes('@') ? undefined : 'latest'
  );
  const expectedDigest =
    expected.digest ??
    (container.imageID?.includes('@') ? parseImage(container.imageID).digest : undefined);
  if (expectedDigest && scanned.digest) {
    return expectedDigest === scanned.digest ? 'matched' : undefined;
  }
  if (!scanned.tag || scanned.repository !== expected.repository || scanned.tag !== expected.tag) {
    return undefined;
  }
  return expectedDigest || requireDigest ? 'tag-only' : 'matched';
}

export function containerFindings(
  containers: Container[],
  reports: VulnerabilityReport[],
  requireDigest = false
) {
  return containers.map(container => {
    const matching = reports.flatMap(report => {
      if (report.metadata.labels?.[containerLabel] !== container.name) return [];
      const imageMatch = matchImage(container, report, requireDigest);
      return imageMatch ? [{ report, imageMatch }] : [];
    });
    // Prefer verified coverage to newer tag-only reports.
    matching.sort(
      (a, b) =>
        Number(b.imageMatch === 'matched') - Number(a.imageMatch === 'matched') ||
        (b.report.report.updateTimestamp ?? '').localeCompare(
          a.report.report.updateTimestamp ?? ''
        ) ||
        a.report.metadata.name.localeCompare(b.report.metadata.name)
    );
    const { report, imageMatch } = matching[0] ?? {};
    return { container, report, imageMatch, findings: report?.report.vulnerabilities ?? [] };
  });
}

export function failedChecks(report: ConfigAuditReport | undefined) {
  return (report?.report.checks ?? []).filter(check => check.success === false);
}
