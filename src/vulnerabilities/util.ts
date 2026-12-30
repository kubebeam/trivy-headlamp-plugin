import { VulnerabilityReport } from '../types/VulnerabilityReport';

export function getImage(vulnerabilityReport: VulnerabilityReport): string {
  const registry =
    vulnerabilityReport.report.registry?.server === 'index.docker.io'
      ? ''
      : vulnerabilityReport.report.registry?.server + '/';

  return `${registry}${vulnerabilityReport.report.artifact.repository}:${vulnerabilityReport.report.artifact.tag}`;
}

export function advisoryUrl(id: string, primaryLink?: string, links: string[] = []) {
  return (
    [primaryLink, ...links].find(link => /^https?:\/\/[^\s]+$/i.test(link ?? '')) ??
    (/^CVE-\d{4}-\d{4,}$/i.test(id)
      ? `https://nvd.nist.gov/vuln/detail/${id.toUpperCase()}`
      : undefined)
  );
}
