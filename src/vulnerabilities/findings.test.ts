import { describe, expect, it } from 'vitest';
import {
  aggregateCVEs,
  aggregateImages,
  clusterScope,
  emptyFilters,
  filterOptions,
  filterScans,
  makeScans,
  summarize,
} from './findings';
import { finding, report } from './testFixtures';

describe('vulnerability dashboard data', () => {
  const scans = [
    ...makeScans(
      [
        report('team-a', 'app', [
          finding('CVE-shared', 'HIGH', '2.0', 8),
          finding('GHSA-unique', 'LOW'),
        ]),
        report('team-a', 'sidecar', [finding('CVE-shared', 'CRITICAL', '', 9)]),
        report('team-b', 'app', [finding('CVE-shared', 'MEDIUM', '  ', 9.5)], 'registry.example'),
        report('team-b', 'empty', []),
      ],
      'namespaced'
    ),
    ...makeScans(
      [report(undefined, 'cluster', [finding('CVE-shared', 'UNKNOWN', '3.0')])],
      'cluster-scoped'
    ),
  ];

  it('counts occurrences and unique IDs with a separate cluster category', () => {
    const summary = summarize(scans);
    expect(summary).toMatchObject({
      total: 5,
      unique: 2,
      namespaced: { Critical: 1, High: 1, Medium: 1, Low: 1 },
      cluster: { Unknown: 1 },
      byNamespace: [
        { namespace: 'team-a', count: 3 },
        { namespace: clusterScope, count: 1 },
        { namespace: 'team-b', count: 1 },
      ],
    });
  });

  it('combines OR within a dimension and AND across dimensions before computing fix availability', () => {
    const filtered = filterScans(scans, {
      ...emptyFilters,
      namespace: ['team-a', 'team-b'],
      workload: [scans[0].workload.value],
      image: [scans[0].image.value],
      severity: ['High', 'Critical'],
      fix: ['reported'],
    });
    expect(filtered.map(scan => scan.reportName)).toEqual(['app']);
    expect(aggregateCVEs(filtered)).toMatchObject([
      { id: 'CVE-shared', total: 1, fixes: 1, fixStatus: 'All' },
    ]);
    expect(summarize(filtered)).toMatchObject({ total: 1, unique: 1 });
    expect(aggregateImages(filtered)[0].idsBySeverity.get('High')?.length).toBe(1);
  });

  it('keeps a zero-finding scan under report filters and removes it under finding filters', () => {
    const filtered = filterScans(scans, { ...emptyFilters, namespace: ['team-b'] });
    expect(filtered.map(scan => scan.reportName)).toEqual(['app', 'empty']);
    expect(
      filterScans(filtered, { ...emptyFilters, severity: ['Medium'] }).map(scan => scan.reportName)
    ).toEqual(['app']);
  });

  it('computes mixed fix availability and highest severity and score independently of order', () => {
    const rows = aggregateCVEs(scans);
    expect(rows).toEqual(aggregateCVEs([...scans].reverse()));
    expect(rows).toMatchObject([
      {
        id: 'CVE-shared',
        severity: 'Critical',
        score: 9.5,
        fixStatus: 'Some',
        fixes: 2,
        total: 4,
        workloads: 3,
        images: 3,
      },
      { id: 'GHSA-unique', fixStatus: 'None', total: 1 },
    ]);
    expect(filterOptions(scans.slice(0, 2)).namespace.map(option => option.value)).toEqual([
      'team-a',
    ]);
  });

  it('keeps different registries and digests separate, with stable ordering', () => {
    const images = makeScans(
      [
        report('team-a', 'sha-a', [], 'index.docker.io', 'sha256:a'),
        report('team-a', 'sha-b', [], 'docker.io', 'sha256:b'),
        report('team-b', 'sha-a', [], 'registry.example', 'sha256:a'),
        report('team-b', 'sha-a-alias', [], 'registry-1.docker.io', 'sha256:a'),
      ],
      'namespaced'
    );
    expect(aggregateImages(images)).toEqual(aggregateImages([...images].reverse()));
    expect(aggregateImages(images).map(row => [row.image, row.reports.length])).toEqual([
      ['docker.io/library/nginx@sha256:a', 2],
      ['docker.io/library/nginx@sha256:b', 1],
      ['registry.example/library/nginx@sha256:a', 1],
    ]);
  });

  it('uses the original image label and latest creation timestamp, deduplicating CVEs', () => {
    const first = report(
      'team-a',
      'first',
      [finding('CVE-shared', 'LOW')],
      'index.docker.io',
      'sha256:a'
    );
    const second = report(
      'team-b',
      'second',
      [finding('CVE-shared', 'HIGH'), finding('CVE-other', 'HIGH')],
      'index.docker.io',
      'sha256:a'
    );
    first.metadata.creationTimestamp = '2026-01-01T00:00:00Z';
    first.report.updateTimestamp = '2026-03-01T00:00:00Z';
    second.metadata.creationTimestamp = '2026-02-01T00:00:00Z';
    const scans = makeScans([first, second], 'namespaced');
    const [image] = aggregateImages(scans);
    expect(image.image).toBe('library/nginx:2');
    expect(image.lastScan).toBe(second.metadata.creationTimestamp);
    expect(image.idsBySeverity.get('High')).toEqual(['CVE-other', 'CVE-shared']);
    expect(image.idsBySeverity.has('Low')).toBe(false);
    expect(aggregateImages([...scans].reverse())).toEqual([image]);
  });

  it('keeps ambiguous image references separate', () => {
    const first = report('team-a', 'app', []);
    const second = report('team-a', 'sidecar', []);
    first.report.artifact.tag = undefined;
    second.report.artifact.tag = undefined;
    const scans = makeScans([first, second], 'namespaced');
    expect(aggregateImages(scans)).toHaveLength(2);
    expect(filterOptions(scans).image.map(option => option.label)).toEqual([
      'docker.io/library/nginx (version unknown) · team-a/app',
      'docker.io/library/nginx (version unknown) · team-a/sidecar',
    ]);
  });

  it('selects a safe advisory independently of the representative finding and input order', () => {
    const reports = [
      report('team-a', 'critical', [
        { ...finding('GHSA-123', 'CRITICAL'), primaryLink: 'javascript:alert(1)' },
        finding('CVE-2025-1003', 'HIGH'),
      ]),
      report('team-b', 'high', [
        { ...finding('GHSA-123', 'HIGH'), links: ['https://example.org/secondary'] },
        { ...finding('CVE-2025-1003', 'LOW'), primaryLink: 'https://example.org/primary' },
        finding('CVE-2025-1004', 'LOW'),
      ]),
    ];
    const rows = aggregateCVEs(makeScans(reports, 'namespaced'));
    expect(rows).toEqual(aggregateCVEs(makeScans([...reports].reverse(), 'namespaced')));
    expect(rows.find(row => row.id === 'GHSA-123')).toMatchObject({
      severity: 'Critical',
      link: 'https://example.org/secondary',
    });
    expect(rows.find(row => row.id === 'CVE-2025-1003')?.link).toBe('https://example.org/primary');
    expect(rows.find(row => row.id === 'CVE-2025-1004')?.link).toBe(
      'https://nvd.nist.gov/vuln/detail/CVE-2025-1004'
    );
  });
});
