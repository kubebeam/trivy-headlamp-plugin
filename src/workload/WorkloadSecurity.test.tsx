import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { isValidElement } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { registerWorkloadSecurity } from './WorkloadSecurity';

const {
  register,
  vulnerabilities,
  audits,
  replicaSets,
  jobs,
  cronJobs,
  getAuthorization,
  clusterRequest,
} = vi.hoisted(() => ({
  register: vi.fn(),
  vulnerabilities: vi.fn(),
  audits: vi.fn(),
  replicaSets: vi.fn(),
  jobs: vi.fn(),
  cronJobs: vi.fn(),
  getAuthorization: vi.fn(),
  clusterRequest: vi.fn(),
}));

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  ApiProxy: { clusterRequest },
  DefaultDetailsViewSection: { MAIN_HEADER: 'MAIN_HEADER', METADATA: 'METADATA' },
  registerDetailsViewSectionsProcessor: register,
  K8s: {
    ResourceClasses: {
      ReplicaSet: { useList: replicaSets },
      Job: { useList: jobs },
      CronJob: { useList: cronJobs },
    },
  },
}));
vi.mock('../model', () => ({
  vulnerabilityreportClass: { useList: vulnerabilities, getAuthorization },
  configauditreportClass: { useList: audits },
}));
vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  StatusLabel: ({ children, status }: { children: ReactNode; status?: string }) => (
    <span data-status={status}>{children}</span>
  ),
  Table: ({
    data,
    columns,
  }: {
    data: Record<string, unknown>[];
    columns: {
      header: string;
      accessorKey?: string;
      accessorFn?: (row: Record<string, unknown>) => ReactNode;
      Cell?: (params: { row: { original: Record<string, unknown> } }) => ReactNode;
    }[];
  }) => (
    <table>
      <thead>
        <tr>
          {columns.map(column => (
            <th key={column.header}>{column.header}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {data.map((row, index) => (
          <tr key={index}>
            {columns.map(column => (
              <td key={column.header}>
                {column.Cell
                  ? column.Cell({ row: { original: row } })
                  : column.accessorFn
                  ? column.accessorFn(row)
                  : String(row[column.accessorKey] ?? '')}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  ),
}));

const cluster = 'wl-calico';
const namespace = 'team-a';
const owner = { apiVersion: 'v1', kind: 'Pod', name: 'web', uid: 'pod-1', controller: true };
const app = { name: 'app', image: 'nginx:2' };
const sidecar = { name: 'sidecar', image: 'nginx:1' };
const cronOwner = {
  apiVersion: 'batch/v1',
  kind: 'CronJob',
  name: 'nightly',
  uid: 'cron-1',
  controller: true,
};
const jobOwner = {
  apiVersion: 'batch/v1',
  kind: 'Job',
  name: 'nightly-run',
  uid: 'job-1',
  controller: true,
};
const workload = (kind = 'Pod', containers = [app, sidecar], parent?: typeof owner) => ({
  cluster,
  jsonData: {
    kind,
    apiVersion: kind === 'Pod' ? 'v1' : ['Job', 'CronJob'].includes(kind) ? 'batch/v1' : 'apps/v1',
    status:
      kind === 'Pod'
        ? {
            containerStatuses: containers.map(({ name }) => ({
              name,
              imageID: `docker-pullable://docker.io/library/nginx@sha256:${name}`,
            })),
          }
        : undefined,
    metadata: {
      name: owner.name,
      uid: owner.uid,
      namespace,
      ownerReferences: parent ? [parent] : undefined,
    },
    spec:
      kind === 'Pod'
        ? { containers }
        : kind === 'CronJob'
        ? { jobTemplate: { spec: { template: { spec: { containers } } } } }
        : { template: { spec: { containers } } },
  },
});
const cronJob = (containers = [app], uid = cronOwner.uid) => ({
  ...workload('CronJob', containers).jsonData,
  metadata: { name: cronOwner.name, uid, namespace },
});
const result = (items: unknown[] = []) => ({
  items: items.map(jsonData => ({ jsonData })),
  clusterResults: { [cluster]: { isLoading: false } },
});
const report = (
  containerName: string,
  tag: string,
  findings = [],
  reportOwner = owner,
  digest: string | null = `sha256:${containerName}`
) => ({
  metadata: {
    name: `pod-web-${containerName}`,
    namespace,
    ownerReferences: [reportOwner],
    labels: { 'trivy-operator.container.name': containerName },
  },
  report: {
    artifact: { repository: 'library/nginx', tag, digest: digest ?? undefined },
    vulnerabilities: findings,
  },
});
const audit = () => ({
  metadata: { name: 'pod-web', namespace, ownerReferences: [owner] },
  report: {
    checks: [
      {
        checkID: 'FAILED-CHECK',
        severity: 'HIGH',
        success: false,
        scope: { type: 'Container', value: 'app' },
        remediation: 'Set a read-only filesystem',
      },
      { checkID: 'PASSED-CHECK', severity: 'LOW', success: true },
    ],
  },
});

function processor() {
  registerWorkloadSecurity();
  return register.mock.lastCall[0];
}

function renderWorkload(resource = workload()) {
  const process = processor();
  const renderAction = (item: ReturnType<typeof workload>) =>
    process(item, [{ id: 'MAIN_HEADER', section: <button>Native action</button> }])[0].section;
  const view = render(renderAction(resource));
  return { rerender: (item: ReturnType<typeof workload>) => view.rerender(renderAction(item)) };
}

beforeEach(() => {
  vi.resetAllMocks();
  vulnerabilities.mockReturnValue(result());
  audits.mockReturnValue(result());
  replicaSets.mockReturnValue(result());
  jobs.mockReturnValue(result());
  cronJobs.mockReturnValue(result());
});

describe('Trivy workload details section', () => {
  it.each(['Deployment', 'Pod', 'DaemonSet', 'StatefulSet', 'ReplicaSet', 'Job', 'CronJob'])(
    'keeps the %s badges in the native sticky header after its actions',
    kind => {
      const process = processor();
      const resource = workload(kind);
      const header = { id: 'MAIN_HEADER', section: <button>Native action</button> };
      const metadata = { id: 'METADATA', section: <div>Metadata</div> };
      const sections = process(resource, [header, metadata]);
      expect(sections.map(section => section.id)).toEqual(['MAIN_HEADER', 'METADATA']);
      expect(sections[1]).toBe(metadata);
      expect(isValidElement(sections[0].section)).toBe(true);
      expect(sections[0].section.props.children[0]).toBe(header.section);
      render(sections[0].section);
      const nativeAction = screen.getByRole('button', { name: 'Native action' });
      const badges = screen.getByRole('region', { name: 'Trivy security findings' });
      expect(
        nativeAction.compareDocumentPosition(badges) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy();
      expect(process(resource, sections)).toBe(sections);
    }
  );

  it('leaves other resource kinds and API groups alone', () => {
    const process = processor();
    expect(process(workload('Service'), [])).toEqual([]);
    expect(process(workload('constructor'), [])).toEqual([]);
    const custom = workload();
    custom.jsonData.apiVersion = 'example.com/v1';
    expect(process(custom, [])).toEqual([]);
  });

  it('renders a finding with an NVD link and identifies the missing sidecar report', () => {
    vulnerabilities.mockReturnValue(
      result([
        report('app', '2', [
          {
            vulnerabilityID: 'CVE-2025-1234',
            severity: 'CRITICAL',
            resource: 'lib-test',
            installedVersion: '1.0',
            fixedVersion: '1.1',
          },
        ]),
      ])
    );
    renderWorkload();
    fireEvent.click(
      screen.getByRole('button', { name: 'Image vulnerabilities: 1 critical (partial)' })
    );
    expect(screen.getByRole('tab', { name: 'Image vulnerabilities', selected: true })).toBeTruthy();
    expect(
      screen.getByRole('option', { name: /sidecar.*No vulnerability report available/ })
    ).toBeTruthy();
    expect(screen.getByRole('link', { name: 'CVE-2025-1234' }).getAttribute('href')).toBe(
      'https://nvd.nist.gov/vuln/detail/CVE-2025-1234'
    );
    expect(screen.getByText('lib-test')).toBeTruthy();
    expect(screen.getAllByRole('columnheader').map(column => column.textContent)).toEqual([
      'Severity',
      'CVE',
      'Artifact',
      'Version',
      'Fix in version',
    ]);
    expect(screen.getByText('CRITICAL').getAttribute('data-status')).toBe('error');
    expect(screen.getByText('1.1')).toBeTruthy();
    expect(screen.getByText('nginx:2@sha256:app')).toBeTruthy();
    expect(screen.getByText('Full image reference')).toBeTruthy();
    fireEvent.change(screen.getByRole('combobox', { name: 'Container' }), {
      target: { value: 'sidecar' },
    });
    expect(screen.getByRole('heading', { name: 'sidecar' })).toBeTruthy();
    expect(screen.getByText('No vulnerability report available')).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'CVE-2025-1234' })).toBeNull();
    expect(vulnerabilities).toHaveBeenCalledWith({
      cluster,
      namespace,
      labelSelector: 'trivy-operator.resource.kind=Pod,trivy-operator.resource.name=web',
    });
  });

  it('shows denied vulnerabilities and lets the user view matching failed checks', () => {
    vulnerabilities.mockReturnValue({ items: [], error: { status: 403 } });
    audits.mockReturnValue(result([audit()]));
    renderWorkload();
    fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: Access denied' }));
    expect(screen.getByRole('alert').textContent).toContain('Access denied');
    fireEvent.click(screen.getByRole('tab', { name: 'Failed configuration checks' }));
    expect(screen.getByText('FAILED-CHECK')).toBeTruthy();
    expect(screen.getByText('Container: app')).toBeTruthy();
    expect(screen.queryByText('PASSED-CHECK')).toBeNull();
  });

  it('shows zero findings as partial when a container report is missing', () => {
    vulnerabilities.mockReturnValue(result([report('app', '2')]));
    renderWorkload();
    fireEvent.click(
      screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings (partial)' })
    );
    expect(screen.getByText('Scan completed with no findings')).toBeTruthy();
    expect(
      screen.getByRole('option', { name: /sidecar.*No vulnerability report available/ })
    ).toBeTruthy();
  });

  it('shows complete zero findings even when the audit API is unavailable', () => {
    vulnerabilities.mockReturnValue(result([report('app', '2'), report('sidecar', '1')]));
    audits.mockReturnValue({ items: [], error: { status: 404 } });
    renderWorkload();
    expect(screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings' })).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Failed configuration checks: API unavailable' })
    );
    expect(screen.getByRole('alert').textContent).toContain(
      'configuration audit reports is unavailable'
    );
  });

  it('reports a namespace restriction separately from a successful empty list', () => {
    vulnerabilities.mockReturnValue({ items: [], clusterResults: {} });
    renderWorkload();
    expect(
      screen.getByRole('button', { name: 'Failed configuration checks: Reports missing' })
    ).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Image vulnerabilities: Namespace restricted' })
    );
    expect(screen.getByRole('alert').textContent).toContain('configured Headlamp namespace scope');
  });

  it('updates an open Deployment drawer when the new ReplicaSet appears', () => {
    const resource = workload('Deployment', [app]);
    const makeReplicaSet = (image: string, uid: string) => ({
      metadata: { name: uid, namespace, uid, ownerReferences: [{ ...owner, kind: 'Deployment' }] },
      spec: { template: { spec: { containers: [{ ...app, image }] } } },
    });
    replicaSets.mockReturnValue(result([makeReplicaSet('nginx:1', 'old')]));
    const { rerender } = renderWorkload(resource);
    fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: Reports missing' }));
    expect(screen.getByRole('alert').textContent).toContain('current Deployment revision');
    expect(vulnerabilities).not.toHaveBeenCalled();

    replicaSets.mockReturnValue(
      result([makeReplicaSet('nginx:1', 'old'), makeReplicaSet('nginx:2', 'new')])
    );
    rerender(resource);
    expect(screen.getByRole('dialog', { name: 'Trivy findings' })).toBeTruthy();
    expect(screen.getByText('Report source: ReplicaSet new')).toBeTruthy();
    expect(vulnerabilities).toHaveBeenCalledWith({
      cluster,
      namespace,
      labelSelector: 'trivy-operator.resource.kind=ReplicaSet,trivy-operator.resource.name=new',
    });
  });

  it.each(['StatefulSet', 'ReplicaSet', 'Job', 'CronJob'])(
    'loads reports owned by the %s itself',
    kind => {
      const resource = workload(kind, [app]);
      const ownReference = { ...owner, kind, apiVersion: resource.jsonData.apiVersion };
      const wrongOwner = { ...ownReference, uid: 'previous' };
      vulnerabilities.mockReturnValue(
        result([
          report('app', '2', [], ownReference),
          report(
            'app',
            '2',
            [{ vulnerabilityID: 'CVE-2025-9999', severity: 'CRITICAL' }],
            wrongOwner
          ),
        ])
      );
      renderWorkload(resource);
      fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings' }));
      expect(screen.getByText('Scan completed with no findings')).toBeTruthy();
      expect(vulnerabilities).toHaveBeenCalledWith({
        cluster,
        namespace,
        labelSelector: `trivy-operator.resource.kind=${kind},trivy-operator.resource.name=${owner.name}`,
      });
      expect(jobs).not.toHaveBeenCalled();
      expect(cronJobs).not.toHaveBeenCalled();
    }
  );

  it('uses the StatefulSet report for a managed Pod only when its image matches', () => {
    const parent = { ...owner, kind: 'StatefulSet', name: 'db', uid: 'sts-1' };
    vulnerabilities.mockReturnValue(result([report('app', '2', [], parent)]));
    const { rerender } = renderWorkload(workload('Pod', [app], parent));
    fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings' }));
    expect(screen.getByText('Report source: StatefulSet db (workload template)')).toBeTruthy();
    const oldPod = workload('Pod', [{ ...app, image: 'nginx:1' }], parent);
    oldPod.jsonData.status.containerStatuses[0].imageID =
      'docker-pullable://docker.io/library/nginx@sha256:old';
    rerender(oldPod);
    expect(screen.getByText('No vulnerability report available')).toBeTruthy();
  });

  it.each(['Job', 'Pod'])(
    'uses the current CronJob report as a template report on the %s',
    kind => {
      const scheduled = workload('Job', [app], cronOwner);
      scheduled.jsonData.metadata = {
        ...scheduled.jsonData.metadata,
        name: jobOwner.name,
        uid: jobOwner.uid,
      };
      jobs.mockReturnValue(result([scheduled.jsonData]));
      cronJobs.mockReturnValue(result([cronJob()]));
      vulnerabilities.mockReturnValue(result([report('app', '2', [], cronOwner)]));
      renderWorkload(kind === 'Job' ? scheduled : workload('Pod', [app], jobOwner));
      fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings' }));
      expect(screen.getByText('Report source: CronJob nightly (workload template)')).toBeTruthy();
      expect(cronJobs).toHaveBeenCalledWith({
        cluster,
        namespace,
        fieldSelector: 'metadata.name=nightly',
      });
      if (kind === 'Pod') {
        expect(jobs).toHaveBeenCalledWith({
          cluster,
          namespace,
          fieldSelector: 'metadata.name=nightly-run',
        });
      }
    }
  );

  it('stops showing the CronJob report for an open Job drawer after the parent template changes', () => {
    const scheduled = workload('Job', [app], cronOwner);
    cronJobs.mockReturnValue(result([cronJob()]));
    vulnerabilities.mockReturnValue(result([report('app', '2', [], cronOwner)]));
    const { rerender } = renderWorkload(scheduled);
    fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings' }));
    cronJobs.mockReturnValue(result([cronJob([{ ...app, image: 'nginx:3' }])]));
    vulnerabilities.mockClear();
    rerender(scheduled);
    expect(screen.getByRole('alert').textContent).toContain('does not describe this run');
    expect(screen.queryByText(/Scan completed with no findings/)).toBeNull();
    expect(vulnerabilities).not.toHaveBeenCalled();
  });

  it('withholds CronJob audit findings after a spec change with the same image', () => {
    const scheduled = workload('Job', [app], cronOwner);
    const updatedContainer = { ...app, securityContext: { runAsNonRoot: true } };
    const changed = cronJob([updatedContainer]);
    cronJobs.mockReturnValue(result([changed]));
    renderWorkload(scheduled);
    fireEvent.click(
      screen.getByRole('button', { name: 'Failed configuration checks: Reports missing' })
    );
    expect(screen.getByRole('alert').textContent).toContain('does not describe this run');
    expect(audits).not.toHaveBeenCalled();
  });

  it('does not query reports for a replaced CronJob or a denied owner lookup', () => {
    const scheduled = workload('Job', [app], cronOwner);
    cronJobs.mockReturnValue(result([cronJob([app], 'different-cron-uid')]));
    const { rerender } = renderWorkload(scheduled);
    fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: Reports missing' }));
    expect(screen.getByRole('alert').textContent).toContain(
      'CronJob that owns this Job is unavailable'
    );
    cronJobs.mockReturnValue({ items: [], error: { status: 403 } });
    rerender(scheduled);
    expect(screen.getByRole('alert').textContent).toContain(
      'Access denied when listing CronJob owners'
    );
    expect(vulnerabilities).not.toHaveBeenCalled();
    expect(audits).not.toHaveBeenCalled();
  });

  it('shows a tag-only report for reference without counting it as current Pod coverage', () => {
    const finding = {
      vulnerabilityID: 'CVE-2025-4321',
      severity: 'CRITICAL',
      resource: 'lib-test',
    };
    vulnerabilities.mockReturnValue(result([report('app', '2', [finding], owner, null)]));
    const { rerender } = renderWorkload(workload('Pod', [app]));
    fireEvent.click(
      screen.getByRole('button', { name: 'Image vulnerabilities: Image unverified' })
    );
    expect(screen.getByText('Running image unverified')).toBeTruthy();
    expect(screen.getByText(/Tag-only report findings/)).toBeTruthy();
    expect(screen.getByRole('link', { name: finding.vulnerabilityID })).toBeTruthy();

    vulnerabilities.mockReturnValue(result([report('app', '2', [finding])]));
    rerender(workload('Pod', [app]));
    expect(screen.queryByText(/Running image unverified/)).toBeNull();
    expect(
      screen.getByRole('button', { name: 'Image vulnerabilities: 1 critical', hidden: true })
    ).toBeTruthy();
  });

  it.each([true, false])('gates rescan for a tag-only report when allowed is %s', async allowed => {
    getAuthorization.mockResolvedValue({ status: { allowed } });
    const tagOnly = report('app', '2', [], owner, null);
    vulnerabilities.mockReturnValue(
      result([
        {
          ...tagOnly,
          apiVersion: 'aquasecurity.github.io/v1alpha1',
          kind: 'VulnerabilityReport',
          metadata: { ...tagOnly.metadata, uid: 'report-uid', resourceVersion: '17' },
        },
      ])
    );
    renderWorkload();
    fireEvent.click(
      screen.getByRole('button', { name: 'Image vulnerabilities: Image unverified' })
    );
    expect(screen.getByText('Running image unverified', { selector: 'p' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Re-scan report' })).toHaveProperty('disabled', true);
    if (!allowed) await screen.findByText('You need patch permission on this report.');
    else
      await waitFor(() =>
        expect(screen.getByRole('button', { name: 'Re-scan report' })).toHaveProperty(
          'disabled',
          false
        )
      );
    expect(getAuthorization).toHaveBeenCalledWith(
      'patch',
      expect.objectContaining({
        namespace,
        name: tagOnly.metadata.name,
      }),
      cluster
    );
    const button = screen.getByRole('button', { name: 'Re-scan report' });
    expect(button).toHaveProperty('disabled', !allowed);
    if (!allowed) {
      fireEvent.click(button);
      expect(clusterRequest).not.toHaveBeenCalled();
    }
  });

  it('refreshes the selected report after a conflict and keeps the container actionable', async () => {
    getAuthorization.mockResolvedValue({ status: { allowed: true } });
    const resource = workload('Pod', [app]);
    resource.jsonData.metadata.uid = 'refresh-test-pod';
    const source = report('app', '2', [], { ...owner, uid: 'refresh-test-pod' });
    const original = {
      ...source,
      apiVersion: 'aquasecurity.github.io/v1alpha1',
      kind: 'VulnerabilityReport',
      metadata: { ...source.metadata, uid: 'refresh-report-uid', resourceVersion: '17' },
    };
    const current = { ...original, metadata: { ...original.metadata, resourceVersion: '18' } };
    clusterRequest.mockRejectedValueOnce({ status: 409 }).mockResolvedValue(current);
    vulnerabilities.mockReturnValue(result([original]));
    renderWorkload(resource);
    fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings' }));
    const rescan = await screen.findByRole('button', { name: 'Re-scan report' });
    await waitFor(() => expect(rescan).toHaveProperty('disabled', false));
    fireEvent.click(rescan);
    await screen.findByText('This report changed. Refresh before requesting a rescan.');
    expect(rescan).toHaveProperty('disabled', true);
    fireEvent.click(screen.getByRole('button', { name: 'Refresh report' }));
    await waitFor(() => expect(rescan).toHaveProperty('disabled', false));
    expect(
      clusterRequest.mock.calls.filter(([, request]) => request.method === 'PATCH')
    ).toHaveLength(1);
  });

  it('counts only verified Pod image findings when another container has a tag-only report', () => {
    const finding = { vulnerabilityID: 'CVE-2025-4321', severity: 'CRITICAL' };
    vulnerabilities.mockReturnValue(
      result([report('app', '2'), report('sidecar', '1', [finding], owner, null)])
    );
    renderWorkload();
    fireEvent.click(
      screen.getByRole('button', { name: 'Image vulnerabilities: 0 findings (partial)' })
    );
    expect(screen.getByText('Scan completed with no findings')).toBeTruthy();
    expect(screen.getByRole('option', { name: /sidecar.*Running image unverified/ })).toBeTruthy();
  });

  it('retains the last audit across a same-image template change without marking the current spec clean', () => {
    const statefulSet = workload('StatefulSet', [app]);
    const previous = audit();
    previous.metadata.ownerReferences = [{ ...owner, kind: 'StatefulSet', apiVersion: 'apps/v1' }];
    previous.report.checks = [];
    audits.mockReturnValue(
      result([
        { ...previous, report: { ...previous.report, updateTimestamp: '2026-01-02T00:00:00Z' } },
      ])
    );
    const { rerender } = renderWorkload(statefulSet);
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Failed configuration checks: Last audit (unverified) · 0 findings',
      })
    );
    const updatedContainer = { ...app, securityContext: { runAsNonRoot: true } };
    rerender(workload('StatefulSet', [updatedContainer]));
    expect(screen.getByRole('alert').textContent).toContain(
      'Coverage of the current workload spec is unverified.'
    );
    expect(screen.getByText('Last audit: 2026-01-02T00:00:00Z')).toBeTruthy();
    expect(
      screen.getByText('The last audit reported no failed configuration checks.')
    ).toBeTruthy();
    expect(screen.queryByText('Failed configuration checks: 0 findings')).toBeNull();
  });

  it('resets the drawer when the selected workload changes', () => {
    const { rerender } = renderWorkload();
    fireEvent.click(screen.getByRole('button', { name: 'Image vulnerabilities: Reports missing' }));
    expect(screen.getByRole('dialog', { name: 'Trivy findings' })).toBeTruthy();
    const next = workload();
    next.jsonData.metadata.uid = 'different-pod';
    rerender(next);
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});
