import type { VulnerabilityReport } from '../types/VulnerabilityReport';
import type { VulnerabilityReportReportVulnerabilities as Finding } from '../types/VulnerabilityReportReportVulnerabilities';
export function finding(
  id: string,
  severity: Finding['severity'],
  fixedVersion = '',
  score = 0
): Finding {
  return {
    vulnerabilityID: id,
    resource: 'test-package',
    installedVersion: '1.0',
    title: id,
    lastModifiedDate: '',
    publishedDate: '',
    severity,
    fixedVersion,
    score,
  };
}

export function report(
  namespace: string | undefined,
  name: string,
  findings: Finding[],
  registry = 'index.docker.io',
  digest?: string
): VulnerabilityReport {
  return {
    apiVersion: 'aquasecurity.github.io/v1alpha1',
    kind: namespace ? 'VulnerabilityReport' : 'ClusterVulnerabilityReport',
    metadata: {
      name,
      namespace,
      labels: {
        'trivy-operator.resource.name': 'web',
        'trivy-operator.resource.kind': 'ReplicaSet',
        'trivy-operator.container.name': name,
      },
    },
    report: {
      artifact: { repository: 'library/nginx', tag: '2', digest },
      os: {},
      registry: { server: registry },
      summary: { criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0, unknownCount: 0 },
      scanner: { name: 'Trivy', vendor: 'Aqua', version: 'test' },
      updateTimestamp: '2026-01-01T00:00:00Z',
      vulnerabilities: findings,
    },
  };
}
