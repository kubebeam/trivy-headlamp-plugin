import type { ClusterVulnerabilityReport } from '../types/ClusterVulnerabilityReport';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';
import type { VulnerabilityReportReportVulnerabilities } from '../types/VulnerabilityReportReportVulnerabilities';

export const severities = ['Critical', 'High', 'Medium', 'Low', 'Unknown'] as const;
export type Severity = (typeof severities)[number];
export const clusterScope = 'Cluster-scoped';

type Scope = 'namespaced' | 'cluster-scoped';
type Report = VulnerabilityReport | ClusterVulnerabilityReport;
type Finding = VulnerabilityReportReportVulnerabilities;
type Option = { value: string; label: string };
export type SeverityCounts = Record<Severity, number>;

export type Scan = {
  scope: Scope;
  namespace: string | undefined;
  reportName: string;
  resourceName: string;
  sbomName: string | undefined;
  workload: Option;
  kind: string;
  container: string;
  image: Option;
  resourceImage: string;
  imageListLabel: string;
  createdAt: string;
  findings: Finding[];
};

export type Filters = {
  namespace: string[];
  workload: string[];
  image: string[];
  severity: string[];
  fix: string[];
};

export const emptyFilters: Filters = {
  namespace: [],
  workload: [],
  image: [],
  severity: [],
  fix: [],
};

function imageIdentity(report: Report, reportKey: string, scope: Scope, source: string): Option {
  const { artifact, registry } = report.report;
  const repository = artifact?.repository?.trim();
  const host = registry?.server
    ?.trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/$/, '');
  const firstPart = repository?.split('/')[0];
  const hasRegistry =
    repository?.includes('/') && (/[.:]/.test(firstPart) || firstPart === 'localhost');
  const registryName = hasRegistry ? firstPart : host || 'docker.io';
  const normalizedHost = /^(index\.docker\.io|registry-1\.docker\.io)$/.test(registryName)
    ? 'docker.io'
    : registryName;
  const path = hasRegistry ? repository.slice(firstPart.length + 1) : repository;
  const normalizedPath =
    path && normalizedHost === 'docker.io' && !path.includes('/') ? `library/${path}` : path;
  const reference = normalizedPath && `${normalizedHost}/${normalizedPath}`;
  const digest = artifact?.digest?.trim();
  const tag = artifact?.tag?.trim();
  const image = reference && (digest ? `${reference}@${digest}` : tag && `${reference}:${tag}`);
  return {
    value: JSON.stringify([scope, image ? 'image' : 'report', image || reportKey]),
    label: image || `${reference ? `${reference} (version unknown)` : 'Unknown image'} · ${source}`,
  };
}

export function makeScans(reports: Report[], scope: Scope): Scan[] {
  return reports.flatMap(report => {
    const metadata = report.metadata;
    if (!metadata?.name || (scope === 'namespaced' && !metadata.namespace)) return [];
    const labels = metadata.labels ?? {};
    const namespace = scope === 'namespaced' ? metadata.namespace : undefined;
    const ref = metadata.ownerReferences?.find(owner => owner.controller);
    const name = ref?.name || labels['trivy-operator.resource.name'] || metadata.name;
    const kind = ref?.kind || labels['trivy-operator.resource.kind'] || 'Unknown';
    const reportKey = JSON.stringify([scope, namespace, metadata.name]);
    const { artifact, registry } = report.report;
    const repository = artifact?.repository;
    const tag = artifact?.tag;
    const registryPrefix =
      registry?.server &&
      registry.server !== 'index.docker.io' &&
      !repository?.startsWith(`${registry.server}/`)
        ? `${registry.server}/`
        : '';
    const image = imageIdentity(
      report,
      reportKey,
      scope,
      `${namespace ?? clusterScope}/${metadata.name}`
    );
    const imageListLabel = repository && tag ? `${repository}:${tag}` : image.label;
    return [
      {
        scope,
        namespace,
        reportName: metadata.name,
        resourceName: labels['trivy-operator.resource.name'] || name,
        sbomName: namespace
          ? metadata.name
          : ref?.kind === 'ClusterSbomReport'
          ? ref.name
          : labels['trivy-operator.resource.name'],
        workload: {
          value: JSON.stringify([scope, namespace, kind, ref?.uid || name]),
          label: `${namespace ?? clusterScope} / ${kind} / ${name}`,
        },
        kind: labels['trivy-operator.resource.kind'] || kind,
        container: labels['trivy-operator.container.name'] ?? '',
        image,
        resourceImage: repository && tag ? `${registryPrefix}${imageListLabel}` : image.label,
        imageListLabel,
        createdAt: metadata.creationTimestamp || '',
        findings: report.report.vulnerabilities ?? [],
      },
    ];
  });
}

function uniqueOptions(options: Option[]) {
  const ordered = options.sort(
    (a, b) => a.label.localeCompare(b.label) || a.value.localeCompare(b.value)
  );
  const seen = new Set<string>();
  return ordered.filter(option => {
    if (seen.has(option.value)) return false;
    seen.add(option.value);
    return true;
  });
}

export function filterOptions(scans: Scan[]): Record<keyof Filters, Option[]> {
  const findings = scans.flatMap(scan => scan.findings);
  const presentSeverities = new Set(findings.map(finding => severityOf(finding.severity)));
  const fixes = new Set(findings.map(hasFix));
  return {
    namespace: uniqueOptions(
      scans.map(({ namespace }) => {
        const label = namespace ?? clusterScope;
        return { value: label, label };
      })
    ),
    workload: uniqueOptions(scans.map(scan => scan.workload)),
    image: uniqueOptions(
      scans.map(({ image, scope }) => ({
        value: image.value,
        label: scope === 'cluster-scoped' ? `${image.label} (${clusterScope})` : image.label,
      }))
    ),
    severity: severities
      .filter(severity => presentSeverities.has(severity))
      .map(value => ({ value, label: value })),
    fix: [
      ...(fixes.has(true) ? [{ value: 'reported', label: 'Fix reported' }] : []),
      ...(fixes.has(false) ? [{ value: 'unreported', label: 'No fix reported' }] : []),
    ],
  };
}

function severityOf(value?: string): Severity {
  return severities.find(severity => severity.toUpperCase() === value?.toUpperCase()) ?? 'Unknown';
}

function hasFix(finding: Finding) {
  return Boolean(finding.fixedVersion?.trim());
}

export function filterScans(scans: Scan[], filters: Filters): Scan[] {
  const matches = (field: keyof Filters, value: string) =>
    filters[field].length === 0 || filters[field].includes(value);

  return scans.flatMap(scan => {
    if (
      !matches('namespace', scan.namespace ?? clusterScope) ||
      !matches('workload', scan.workload.value) ||
      !matches('image', scan.image.value)
    )
      return [];
    if (!filters.severity.length && !filters.fix.length) return [scan];

    const findings = scan.findings.filter(
      finding =>
        matches('severity', severityOf(finding.severity)) &&
        matches('fix', hasFix(finding) ? 'reported' : 'unreported')
    );
    return findings.length ? [{ ...scan, findings }] : [];
  });
}

export function severityCounts(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0, Unknown: 0 };
  for (const finding of findings) counts[severityOf(finding.severity)]++;
  return counts;
}

export function summarize(scans: Scan[]) {
  const findings = scans.flatMap(scan => scan.findings);
  const byNamespace = new Map<string, number>();
  for (const scan of scans) {
    if (!scan.findings.length) continue;
    const namespace = scan.namespace ?? clusterScope;
    byNamespace.set(namespace, (byNamespace.get(namespace) ?? 0) + scan.findings.length);
  }
  return {
    total: findings.length,
    unique: new Set(findings.map(finding => finding.vulnerabilityID).filter(Boolean)).size,
    namespaced: severityCounts(
      scans.filter(scan => scan.scope === 'namespaced').flatMap(scan => scan.findings)
    ),
    cluster: severityCounts(
      scans.filter(scan => scan.scope === 'cluster-scoped').flatMap(scan => scan.findings)
    ),
    byNamespace: [...byNamespace]
      .map(([namespace, count]) => ({ namespace, count }))
      .sort((a, b) => b.count - a.count || a.namespace.localeCompare(b.namespace)),
  };
}

type CVEGroup = {
  id: string;
  representative: Finding;
  primaryLinks: Set<string>;
  relatedLinks: Set<string>;
  severity: Severity;
  score: number;
  packages: Set<string>;
  workloads: Set<string>;
  images: Set<string>;
  total: number;
  fixes: number;
};

function compareFindings(a: Finding, b: Finding) {
  return (
    severities.indexOf(severityOf(a.severity)) - severities.indexOf(severityOf(b.severity)) ||
    (b.score ?? -1) - (a.score ?? -1) ||
    (a.title ?? '').localeCompare(b.title ?? '')
  );
}

function isAdvisoryURL(link?: string): link is string {
  if (!link || !/^https?:\/\/[^\s]+$/i.test(link)) return false;
  try {
    const { protocol, hostname } = new URL(link);
    return Boolean(hostname) && (protocol === 'https:' || protocol === 'http:');
  } catch {
    return false;
  }
}

export function aggregateCVEs(scans: Scan[]) {
  const groups = new Map<string, CVEGroup>();
  for (const scan of scans) {
    for (const finding of scan.findings) {
      const id = finding.vulnerabilityID;
      if (!id) continue;
      let group = groups.get(id);
      if (!group) {
        group = {
          id,
          representative: finding,
          primaryLinks: new Set(),
          relatedLinks: new Set(),
          severity: severityOf(finding.severity),
          score: finding.score ?? 0,
          packages: new Set(),
          workloads: new Set(),
          images: new Set(),
          total: 0,
          fixes: 0,
        };
        groups.set(id, group);
      }
      if (compareFindings(finding, group.representative) < 0) {
        group.representative = finding;
        group.severity = severityOf(finding.severity);
      }
      if (isAdvisoryURL(finding.primaryLink)) group.primaryLinks.add(finding.primaryLink);
      for (const link of finding.links ?? []) {
        if (isAdvisoryURL(link)) group.relatedLinks.add(link);
      }
      group.score = Math.max(group.score, finding.score ?? 0);
      group.packages.add([finding.resource, finding.installedVersion].filter(Boolean).join(' '));
      group.workloads.add(scan.workload.value);
      group.images.add(scan.image.value);
      group.total++;
      group.fixes += Number(hasFix(finding));
    }
  }
  return [...groups.values()]
    .map(group => ({
      id: group.id,
      title: group.representative.title,
      link:
        [...group.primaryLinks].sort()[0] ??
        [...group.relatedLinks].sort()[0] ??
        (/^CVE-\d{4}-\d{4,}$/i.test(group.id)
          ? `https://nvd.nist.gov/vuln/detail/${group.id.toUpperCase()}`
          : undefined),
      severity: group.severity,
      score: group.score,
      packages: [...group.packages].sort().join('\n'),
      workloads: group.workloads.size,
      images: group.images.size,
      total: group.total,
      fixes: group.fixes,
      fixStatus: group.fixes === group.total ? 'All' : group.fixes ? 'Some' : 'None',
    }))
    .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
}

export function imageIdentitiesByLabel(scans: Scan[], getLabel: (scan: Scan) => string) {
  const identitiesByLabel = new Map<string, Set<string>>();
  for (const scan of scans) {
    const label = getLabel(scan);
    const identities = identitiesByLabel.get(label) ?? new Set<string>();
    identities.add(scan.image.label);
    identitiesByLabel.set(label, identities);
  }
  return identitiesByLabel;
}

export function aggregateImages(scans: Scan[]) {
  const groups = new Map<string, Scan[]>();
  const identitiesByLabel = imageIdentitiesByLabel(scans, scan => scan.imageListLabel);
  for (const scan of scans) {
    const group = groups.get(scan.image.value);
    if (group) group.push(scan);
    else groups.set(scan.image.value, [scan]);
  }
  return Array.from(groups.values(), reports => {
    reports.sort(
      (a, b) =>
        b.createdAt.localeCompare(a.createdAt) ||
        (a.namespace ?? '').localeCompare(b.namespace ?? '') ||
        a.reportName.localeCompare(b.reportName)
    );
    const first = reports[0];
    const uniqueFindings = new Map<string, Finding>();
    for (const scan of reports) {
      for (const finding of scan.findings) {
        if (!finding.vulnerabilityID) continue;
        const previous = uniqueFindings.get(finding.vulnerabilityID);
        if (!previous || compareFindings(finding, previous) < 0) {
          uniqueFindings.set(finding.vulnerabilityID, finding);
        }
      }
    }
    const idsBySeverity = new Map<Severity, string[]>();
    for (const [id, finding] of uniqueFindings) {
      const severity = severityOf(finding.severity);
      const ids = idsBySeverity.get(severity) ?? [];
      ids.push(id);
      idsBySeverity.set(severity, ids);
    }
    for (const ids of idsBySeverity.values()) ids.sort();
    return {
      image:
        identitiesByLabel.get(first.imageListLabel)?.size > 1
          ? first.image.label
          : first.imageListLabel,
      imageKey: first.image.value,
      lastScan: first.createdAt,
      namespaces: [...new Set(reports.map(report => report.namespace ?? clusterScope))].sort(),
      idsBySeverity,
      reports,
    };
  }).sort((a, b) => a.image.localeCompare(b.image) || a.imageKey.localeCompare(b.imageKey));
}
