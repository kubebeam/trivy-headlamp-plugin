import { renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';
import {
  checkRescanPermission,
  refreshedReport,
  refreshRescanReport,
  reportKey,
  reportTtlAnnotation,
  startRescan,
  useReportRescans,
} from './reportRescan';

const { clusterRequest, getAuthorization } = vi.hoisted(() => ({
  clusterRequest: vi.fn(),
  getAuthorization: vi.fn(),
}));
vi.mock('@kinvolk/headlamp-plugin/lib', () => ({ ApiProxy: { clusterRequest } }));
vi.mock('../model', () => ({ vulnerabilityreportClass: { getAuthorization } }));

const cluster = 'workload';
const namespace = 'team-a';
const name = 'replicaset-web-app';
const key = reportKey(cluster, namespace, name);
const report = (uid = 'old', owner = 'replicaset-uid'): VulnerabilityReport => ({
  apiVersion: 'aquasecurity.github.io/v1alpha1',
  kind: 'VulnerabilityReport',
  metadata: {
    uid,
    namespace,
    name,
    resourceVersion: uid === 'old' ? '17' : '18',
    labels: { 'trivy-operator.container.name': 'app' },
    ownerReferences: [
      { apiVersion: 'apps/v1', kind: 'ReplicaSet', uid: owner, name: 'web', controller: true },
    ],
  },
  report: { vulnerabilities: [], summary: {} } as VulnerabilityReport['report'],
});

function operation() {
  const { result, unmount } = renderHook(useReportRescans);
  const entry = result.current.get(key);
  unmount();
  return entry;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.resetAllMocks();
});
afterEach(async () => {
  await vi.runAllTimersAsync();
  vi.useRealTimers();
});

describe('vulnerability report rescan', () => {
  it('checks patch permission for one report in its namespace and cluster', async () => {
    getAuthorization.mockResolvedValue({ status: { allowed: false } });
    await expect(checkRescanPermission(cluster, namespace, name, 'v1alpha1')).resolves.toBe(false);
    expect(getAuthorization).toHaveBeenCalledWith(
      'patch',
      {
        group: 'aquasecurity.github.io',
        version: 'v1alpha1',
        resource: 'vulnerabilityreports',
        namespace,
        name,
      },
      cluster
    );
  });

  it('patches only TTL with preconditions, deduplicates requests and waits through deletion', async () => {
    const original = report();
    original.metadata.annotations = { example: 'preserved' };
    clusterRequest
      .mockResolvedValueOnce(original)
      .mockRejectedValueOnce({ status: 404 })
      .mockResolvedValueOnce(original)
      .mockResolvedValueOnce(report('replacement'));

    const first = startRescan(cluster, original);
    await startRescan(cluster, original);
    expect(operation()?.phase).toBe('waiting');
    expect(clusterRequest).toHaveBeenCalledOnce();
    const [path, request] = clusterRequest.mock.calls[0];
    expect(path).toBe(
      `/apis/aquasecurity.github.io/v1alpha1/namespaces/${namespace}/vulnerabilityreports/${name}`
    );
    expect(request).toMatchObject({
      cluster,
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json-patch+json' },
    });
    expect(JSON.parse(request.body)).toEqual([
      { op: 'test', path: '/metadata/uid', value: 'old' },
      { op: 'test', path: '/metadata/resourceVersion', value: '17' },
      {
        op: 'add',
        path: '/metadata/annotations/trivy-operator.aquasecurity.github.io~1report-ttl',
        value: '1s',
      },
    ]);
    await vi.advanceTimersByTimeAsync(6_000);
    expect(operation()?.phase).toBe('waiting');
    await vi.advanceTimersByTimeAsync(8_000);
    await first;
    expect(operation()).toMatchObject({ phase: 'completed', replacement: report('replacement') });
  });

  it('does not accept a replacement from another workload', async () => {
    const original = report();
    original.metadata.annotations = { [reportTtlAnnotation]: '1s' };
    clusterRequest.mockResolvedValueOnce(report('replacement', 'other-owner'));
    const pending = startRescan(cluster, original);
    await vi.advanceTimersByTimeAsync(2_000);
    await pending;
    expect(clusterRequest).toHaveBeenCalledOnce();
    expect(clusterRequest.mock.calls[0][1].method).toBeUndefined();
    expect(operation()).toMatchObject({
      phase: 'error',
      message: expect.stringContaining('different workload'),
    });
  });

  it('reports access denied when authorization changes before patching', async () => {
    clusterRequest.mockRejectedValueOnce({ status: 403 });
    await startRescan(cluster, report());
    expect(operation()).toMatchObject({
      phase: 'error',
      message: expect.stringContaining('Access denied'),
    });
  });

  it('does not patch the replacement when a precondition fails', async () => {
    clusterRequest
      .mockRejectedValueOnce({ status: 422 })
      .mockResolvedValueOnce(report('replacement'));
    await startRescan(cluster, report());
    expect(operation()).toMatchObject({
      phase: 'error',
      message: expect.stringContaining('report was replaced'),
    });
    expect(
      clusterRequest.mock.calls.filter(([, request]) => request.method === 'PATCH')
    ).toHaveLength(1);
  });

  it('refreshes a stale report after a conflict without another PATCH', async () => {
    const original = report();
    const current = report();
    current.metadata.resourceVersion = 'fresh';
    clusterRequest
      .mockRejectedValueOnce({ status: 409 })
      .mockResolvedValueOnce(current)
      .mockResolvedValueOnce(current);
    await startRescan(cluster, original);
    expect(operation()).toMatchObject({ phase: 'error', refreshable: true });
    await refreshRescanReport(operation());
    expect(refreshedReport(original, operation())).toBe(current);
    expect(
      clusterRequest.mock.calls.filter(([, request]) => request.method === 'PATCH')
    ).toHaveLength(1);
  });

  it('removes the old snapshot after a refresh returns 404', async () => {
    const original = report();
    clusterRequest.mockRejectedValue({ status: 404 });
    await startRescan(cluster, original);
    await refreshRescanReport(operation());
    expect(operation()).toMatchObject({ phase: 'refreshed' });
    expect(refreshedReport(original, operation())).toBeUndefined();
  });

  it('reports throttling as a retryable submission error without polling', async () => {
    clusterRequest.mockRejectedValueOnce({ status: 429 });
    await startRescan(cluster, report());
    expect(operation()).toMatchObject({
      phase: 'error',
      refreshable: false,
      message: expect.stringContaining('throttling'),
    });
    expect(clusterRequest).toHaveBeenCalledExactlyOnceWith(
      expect.any(String),
      expect.objectContaining({ method: 'PATCH' })
    );
  });

  it('times out without resubmitting an ambiguous request', async () => {
    clusterRequest.mockRejectedValueOnce({ status: 408 }).mockRejectedValue({ status: 404 });
    const pending = startRescan(cluster, report());
    await vi.advanceTimersByTimeAsync(300_000);
    await pending;
    expect(operation()).toMatchObject({
      phase: 'error',
      message: expect.stringContaining('timed out'),
    });
    expect(
      clusterRequest.mock.calls.filter(([, request]) => request.method === 'PATCH')
    ).toHaveLength(1);
  });
});
