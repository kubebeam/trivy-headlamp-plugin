import { describe, expect, it } from 'vitest';
import type { ConfigAuditReport } from '../types/ConfigAuditReport';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';
import { advisoryUrl } from '../vulnerabilities/util';
import type { Deployment, Workload } from './reportMatching';
import {
  containerFindings,
  failedChecks,
  findCurrentReplicaSet,
  getReportOwner,
  reportSelector,
  reportsForOwner,
  workloadContainers,
} from './reportMatching';

const namespace = 'team-a';
const revision = 'deployment.kubernetes.io/revision';
const deployment: Deployment = {
  kind: 'Deployment',
  metadata: { name: 'web', namespace, uid: 'deployment', annotations: { [revision]: '1' } },
  spec: {
    template: {
      metadata: { labels: { app: 'web' } },
      spec: { containers: [{ name: 'app', image: 'nginx:2' }] },
    },
  },
};
const ownerReference = (kind: string, name: string, uid: string) => ({
  apiVersion: 'apps/v1',
  controller: true,
  kind,
  name,
  uid,
});
const replicaSet = (image: string, id: string, version: string, owner = 'deployment') => ({
  metadata: {
    name: id,
    uid: id,
    namespace,
    annotations: { [revision]: version },
    ownerReferences: [ownerReference('Deployment', 'web', owner)],
  },
  spec: {
    template: {
      metadata: { labels: { 'pod-template-hash': id, app: 'web' } },
      spec: { containers: [{ image, name: 'app' }] },
    },
  },
});

function report(uid: string, tag: string, container = 'app', digest?: string): VulnerabilityReport {
  return {
    apiVersion: 'aquasecurity.github.io/v1alpha1',
    kind: 'VulnerabilityReport',
    metadata: {
      name: `${uid}-${container}`,
      namespace,
      ownerReferences: [ownerReference('ReplicaSet', 'web', uid)],
      labels: { 'trivy-operator.container.name': container },
    },
    report: {
      registry: { server: 'index.docker.io' },
      artifact: { repository: 'library/nginx', tag, digest },
      vulnerabilities: [],
      os: {},
      scanner: { name: 'Trivy', vendor: 'Aqua', version: 'test' },
      summary: { criticalCount: 0, highCount: 0, lowCount: 0, mediumCount: 0, unknownCount: 0 },
      updateTimestamp: '2026-01-01T00:00:00Z',
    },
  };
}

describe('workload report matching', () => {
  it('follows the desired Deployment template despite an annotation still pointing at the old revision', () => {
    const previous = replicaSet('nginx:1', 'old', '1');
    const current = replicaSet('nginx:2', 'new', '2');
    const unrelated = replicaSet('nginx:2', 'other', '2', 'other-deployment');
    expect(findCurrentReplicaSet(deployment, [previous, unrelated])).toBeUndefined();
    expect(findCurrentReplicaSet(deployment, [previous, unrelated, current])?.uid).toBe('new');
  });

  it('does not guess when identical current templates have ambiguous revisions', () => {
    const first = replicaSet('nginx:2', 'first', '1');
    const second = replicaSet('nginx:2', 'second', '1');
    expect(findCurrentReplicaSet(deployment, [first, second])).toBeUndefined();
  });

  it('uses the actual ReplicaSet identity for a Pod from an older revision', () => {
    const pod: Workload = {
      kind: 'Pod',
      metadata: {
        name: 'web-old',
        namespace,
        uid: 'pod',
        ownerReferences: [ownerReference('ReplicaSet', 'web', 'old')],
      },
      spec: { containers: [{ name: 'app', image: 'nginx:1' }] },
    };
    const old = report('old', '1');
    const wrongNamespace = { ...old, metadata: { ...old.metadata, namespace: 'team-b' } };
    expect(
      reportsForOwner([report('new', '2'), old, wrongNamespace], getReportOwner(pod), namespace)
    ).toEqual([old]);
  });

  it('uses the DaemonSet as source for a managed Pod and keeps init container identity', () => {
    const pod: Workload = {
      kind: 'Pod',
      metadata: {
        name: 'agent-pod',
        namespace,
        ownerReferences: [ownerReference('DaemonSet', 'agent', 'agent')],
      },
      spec: {
        containers: [{ name: 'agent', image: 'nginx:2' }],
        initContainers: [{ name: 'init', image: 'nginx:1' }],
      },
    };
    expect(getReportOwner(pod)).toMatchObject({ kind: 'DaemonSet', uid: 'agent' });
    expect(workloadContainers(pod)).toMatchObject([
      { name: 'agent' },
      { name: 'init', init: true },
    ]);
  });

  it('matches by container and image, including default registry and a digest pin', () => {
    const app = report('new', '2');
    const sidecar = report('new', '', 'sidecar', 'sha256:second');
    const results = containerFindings(
      [
        { name: 'app', image: 'docker.io/nginx:2' },
        { name: 'sidecar', image: 'nginx@sha256:second' },
        { name: 'init', image: 'nginx:2' },
      ],
      [report('new', '1'), app, sidecar]
    );
    expect(results.map(result => result.report)).toEqual([app, sidecar, undefined]);
    expect(results[0].findings).toEqual([]);
  });

  it('rejects a report for a different runtime digest even when the tag matches', () => {
    const results = containerFindings(
      [
        {
          name: 'app',
          image: 'nginx:2',
          imageID: 'docker-pullable://docker.io/library/nginx@sha256:new',
        },
      ],
      [report('new', '2', 'app', 'sha256:old')]
    );
    expect(results[0].report).toBeUndefined();
  });

  it('prefers an exact digest match to a more recent report for the same tag', () => {
    const sameTag = report('new', '2');
    sameTag.report.updateTimestamp = '2026-01-02T00:00:00Z';
    const exactDigest = report('new', '2', 'app', 'sha256:new');
    const container = {
      name: 'app',
      image: 'nginx:2',
      imageID: 'docker-pullable://docker.io/library/nginx@sha256:new',
    };
    expect(containerFindings([container], [sameTag])[0]).toMatchObject({
      report: sameTag,
      imageMatch: 'tag-only',
    });
    expect(containerFindings([container], [sameTag, exactDigest])[0]).toMatchObject({
      report: exactDigest,
      imageMatch: 'matched',
    });
  });

  it('treats only the matching tag as reference when a Pod runtime digest is unavailable', () => {
    const sameTag = report('new', '2', 'app', 'sha256:new');
    expect(
      containerFindings([{ name: 'app', image: 'nginx:2' }], [sameTag], true)[0]
    ).toMatchObject({ imageMatch: 'tag-only' });
  });

  it('keeps long-name reports eligible for matching by owner UID', () => {
    const owner = { kind: 'ReplicaSet', uid: 'new', name: 'a'.repeat(64) };
    expect(reportSelector(owner)).toBe('trivy-operator.resource.kind=ReplicaSet');
    expect(reportsForOwner([report('new', '2')], owner, namespace)).toHaveLength(1);
  });

  it('shows only failed checks and uses safe advisory links', () => {
    expect(
      failedChecks({
        report: {
          checks: [
            { checkID: 'pass', success: true },
            { checkID: 'fail', success: false },
          ],
        },
      } as ConfigAuditReport).map(check => check.checkID)
    ).toEqual(['fail']);
    expect(advisoryUrl('CVE-2025-1234', 'javascript:alert(1)')).toBe(
      'https://nvd.nist.gov/vuln/detail/CVE-2025-1234'
    );
    expect(advisoryUrl('GHSA-example', undefined, ['https://example.com/advisory'])).toBe(
      'https://example.com/advisory'
    );
    expect(advisoryUrl('GHSA-example')).toBeUndefined();
  });
});
