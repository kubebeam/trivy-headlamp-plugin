import {
  DefaultDetailsViewSection,
  registerDetailsViewSectionsProcessor,
} from '@kinvolk/headlamp-plugin/lib';
import { Table } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Alert,
  Box,
  Button,
  Chip,
  Drawer,
  Paper,
  Stack,
  Tab,
  Tabs,
  TextField,
  Typography,
} from '@mui/material';
import { Fragment, isValidElement, useId, useState } from 'react';
import { makeSeverityLabel } from '../common/SeverityLabel';
import type { ConfigAuditReportReportChecks } from '../types/ConfigAuditReportReportChecks';
import {
  isRescanPending,
  reportContainer,
  reportLocation,
  updatedReport,
} from '../vulnerabilities/reportRescan';
import { ReportRescanAction, ReportRescanStatus } from '../vulnerabilities/ReportRescanAction';
import { VulnerabilityResults } from '../vulnerabilities/VulnerabilityResults';
import type { Deployment, Job, ReportOwner, Workload } from './reportMatching';
import {
  controllerOf,
  findCurrentReplicaSet,
  getReportOwner,
  isCurrentCronJobTemplate,
  scannedImage,
  workloadApiVersions,
} from './reportMatching';
import type { ReportIssue } from './useWorkloadReports';
import {
  listIssue,
  useBatchOwner,
  useDeploymentReplicaSets,
  useWorkloadReports,
} from './useWorkloadReports';

type Section = 'vulnerabilities' | 'configuration';
type ReportData = ReturnType<typeof useWorkloadReports>;
type WorkloadContext = { workload: Workload; cluster: string; namespace: string };
type Selection = { section: Section | null; setSection: (section: Section | null) => void };
const badgeTitle: Record<Section, string> = {
  vulnerabilities: 'Image vulnerabilities',
  configuration: 'Failed configuration checks',
};
const severityOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];

export function registerWorkloadSecurity() {
  registerDetailsViewSectionsProcessor((resource, sections) => {
    const workload = resource?.jsonData as Workload | undefined;
    const kind = workload?.kind;
    if (
      !resource ||
      !workload ||
      !Object.prototype.hasOwnProperty.call(workloadApiVersions, kind)
    ) {
      return sections;
    }
    const { uid, namespace } = workload.metadata;
    const cluster = resource.cluster;
    if (
      !uid ||
      !namespace ||
      !cluster ||
      resource.jsonData.apiVersion !== workloadApiVersions[kind]
    ) {
      return sections;
    }
    const headerIndex = sections.findIndex(
      section =>
        section &&
        typeof section === 'object' &&
        'id' in section &&
        section.id === DefaultDetailsViewSection.MAIN_HEADER
    );
    const header = sections[headerIndex];
    if (!header || typeof header !== 'object' || !('section' in header)) return sections;
    const nativeHeader = header.section;
    const sectionKey = 'trivy-workload-security';
    if (!isValidElement(nativeHeader) || nativeHeader.key === sectionKey) return sections;

    // Headlamp renders MAIN_HEADER in its sticky header. Keep the badges in that
    // same section, below the native actions, so the scrollable body cannot clip them.
    return [
      ...sections.slice(0, headerIndex),
      {
        ...header,
        section: (
          <Fragment key={sectionKey}>
            {nativeHeader}
            <WorkloadSecurity
              key={`${cluster}/${namespace}/${uid}`}
              workload={workload}
              cluster={cluster}
              namespace={namespace}
            />
          </Fragment>
        ),
      },
      ...sections.slice(headerIndex + 1),
    ];
  });
}

function WorkloadSecurity(context: WorkloadContext) {
  const [section, setSection] = useState<Section | null>(null);
  const selection = { section, setSection };
  const { workload } = context;
  if (workload.kind === 'Deployment') {
    return <DeploymentSecurity {...context} workload={workload} selection={selection} />;
  }
  const owner = getReportOwner(workload);
  if (workload.kind === 'Job') {
    return <JobSecurity {...context} job={workload} selection={selection} />;
  }
  if (workload.kind === 'Pod' && owner.kind === 'Job') {
    return <JobPodSecurity {...context} owner={owner} selection={selection} />;
  }
  return <WorkloadReportSecurity {...context} owner={owner} selection={selection} />;
}

function DeploymentSecurity({
  selection,
  ...context
}: WorkloadContext & { workload: Deployment; selection: Selection }) {
  const { cluster, namespace, workload } = context;
  const replicaSets = useDeploymentReplicaSets(workload, cluster, namespace);
  const owner = findCurrentReplicaSet(
    workload,
    (replicaSets.items ?? []).map(item => item.jsonData)
  );
  if (owner && !replicaSets.error)
    return <WorkloadReportSecurity {...context} owner={owner} selection={selection} />;

  const issue = listIssue(replicaSets, cluster, 'ReplicaSets') ?? {
    label: 'Reports missing',
    message: 'No ReplicaSet found for the current Deployment revision.',
  };
  return <FindingsPanel issue={issue} selection={selection} />;
}

function JobPodSecurity({
  owner,
  selection,
  ...context
}: WorkloadContext & { owner: ReportOwner; selection: Selection }) {
  const { cluster, namespace } = context;
  const { resource: job, issue } = useBatchOwner('Job', owner, cluster, namespace);
  if (job && !issue) return <JobSecurity {...context} job={job} selection={selection} />;
  return (
    <FindingsPanel
      selection={selection}
      issue={
        issue ?? { label: 'Reports missing', message: 'The Job that owns this Pod is unavailable.' }
      }
    />
  );
}

function JobSecurity({
  job,
  selection,
  ...context
}: WorkloadContext & { job: Job; selection: Selection }) {
  const controller = controllerOf(job.metadata);
  if (controller?.kind === 'CronJob') {
    return <ScheduledJobSecurity {...context} job={job} owner={controller} selection={selection} />;
  }
  return <WorkloadReportSecurity {...context} owner={getReportOwner(job)} selection={selection} />;
}

function ScheduledJobSecurity({
  job,
  owner,
  selection,
  ...context
}: WorkloadContext & { job: Job; owner: ReportOwner; selection: Selection }) {
  const { cluster, namespace } = context;
  const { resource: cronJob, issue } = useBatchOwner('CronJob', owner, cluster, namespace);
  if (issue || !cronJob) {
    return (
      <FindingsPanel
        selection={selection}
        issue={
          issue ?? {
            label: 'Reports missing',
            message: 'The CronJob that owns this Job is unavailable.',
          }
        }
      />
    );
  }
  if (!isCurrentCronJobTemplate(job, cronJob)) {
    return (
      <FindingsPanel
        selection={selection}
        issue={{
          label: 'Reports missing',
          message:
            'The current CronJob template differs from this Job. Its report does not describe this run.',
        }}
      />
    );
  }
  return <WorkloadReportSecurity {...context} owner={owner} selection={selection} />;
}

function WorkloadReportSecurity({
  workload,
  owner,
  cluster,
  namespace,
  selection,
}: WorkloadContext & { owner: ReportOwner; selection: Selection }) {
  const data = useWorkloadReports(workload, owner, cluster, namespace);
  return <FindingsPanel data={data} owner={owner} selection={selection} />;
}

function findingsLabel(
  findings: { severity: string }[],
  complete: boolean,
  issue?: ReportIssue,
  partial = false
) {
  const counts = severityOrder.flatMap(severity => {
    const count = findings.filter(finding => finding.severity?.toUpperCase() === severity).length;
    return count ? [`${count} ${severity.toLowerCase()}`] : [];
  });
  const other =
    findings.length -
    findings.filter(finding => severityOrder.includes(finding.severity?.toUpperCase())).length;
  if (other > 0) counts.push(`${other} other`);
  if (findings.length) return `${counts.join(', ')}${complete ? '' : ' (partial)'}`;
  if (issue) return issue.label;
  if (partial) return '0 findings (partial)';
  return complete ? '0 findings' : 'Reports missing';
}

function FindingsPanel({
  data,
  owner,
  issue,
  selection: { section, setSection },
}: {
  data?: ReportData;
  owner?: ReportOwner;
  issue?: ReportIssue;
  selection: Selection;
}) {
  const id = useId();
  const containers = data?.containers ?? [];
  const verifiedFindings = containers.flatMap(({ findings, imageMatch }) =>
    imageMatch === 'matched' ? findings : []
  );
  const hasVerifiedCoverage = containers.some(({ imageMatch }) => imageMatch === 'matched');
  const hasUnverifiedReports = containers.some(({ imageMatch }) => imageMatch === 'tag-only');
  const complete =
    hasVerifiedCoverage && containers.every(({ imageMatch }) => imageMatch === 'matched');
  const vulnerabilityIssue = issue ?? data?.vulnerabilityIssue;
  const labels = {
    vulnerabilities:
      !vulnerabilityIssue && !hasVerifiedCoverage && hasUnverifiedReports
        ? 'Image unverified'
        : findingsLabel(
            verifiedFindings,
            complete && !vulnerabilityIssue,
            vulnerabilityIssue,
            hasVerifiedCoverage && !complete
          ),
    configuration: data?.lastConfigReport
      ? `Last audit (unverified) · ${findingsLabel(data.checks, true)}`
      : findingsLabel([], false, issue ?? data?.configIssue),
  };

  return (
    <>
      <Stack
        component="section"
        aria-label="Trivy security findings"
        direction="row"
        spacing={1}
        useFlexGap
        alignItems="center"
        flexWrap="wrap"
        sx={{ px: { xs: 0, sm: 2 }, py: 1, minWidth: 0 }}
      >
        {(['vulnerabilities', 'configuration'] as const).map(key => {
          const countLabel =
            key === 'configuration' && data?.lastConfigReport
              ? findingsLabel(data.checks, true)
              : labels[key];
          return (
            <Chip
              key={key}
              size="small"
              variant="outlined"
              label={`${
                key === 'vulnerabilities' ? 'Vulnerabilities' : 'Config checks'
              } · ${countLabel}`}
              aria-label={`${badgeTitle[key]}: ${labels[key]}`}
              title={`${badgeTitle[key]}: ${labels[key]}`}
              color={
                labels[key].includes(' critical')
                  ? 'error'
                  : labels[key].includes(' high')
                  ? 'warning'
                  : 'default'
              }
              sx={{ maxWidth: '100%' }}
              onClick={() => setSection(key)}
              aria-haspopup="dialog"
            />
          );
        })}
      </Stack>
      <Drawer
        anchor="right"
        open={section !== null}
        onClose={() => setSection(null)}
        sx={{
          zIndex: theme =>
            Math.max(theme.zIndex.modal, theme.zIndex.appBar + 1, theme.zIndex.drawer + 2),
        }}
        PaperProps={{
          role: 'dialog',
          'aria-modal': true,
          'aria-labelledby': id,
          sx: { width: 'min(54rem, 100%)', overflow: 'hidden' },
        }}
      >
        <Box sx={{ px: { xs: 2, sm: 3 }, pt: 2, borderBottom: 1, borderColor: 'divider' }}>
          <Stack direction="row" justifyContent="space-between" alignItems="center" spacing={2}>
            <Typography component="h2" variant="h6" id={id}>
              Trivy findings
            </Typography>
            <Button size="small" onClick={() => setSection(null)}>
              Close
            </Button>
          </Stack>
          {owner && (
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ overflowWrap: 'anywhere', mt: 0.5 }}
            >
              Report source: {owner.kind} {owner.name}
              {['CronJob', 'DaemonSet', 'StatefulSet'].includes(owner.kind) &&
                ' (workload template)'}
            </Typography>
          )}
          <Tabs
            value={section ?? 'vulnerabilities'}
            onChange={(_, next: Section) => setSection(next)}
            variant="scrollable"
            scrollButtons="auto"
            aria-label="Trivy report type"
          >
            {(['vulnerabilities', 'configuration'] as const).map(key => (
              <Tab
                key={key}
                id={`${id}-${key}`}
                aria-controls={`${id}-panel`}
                value={key}
                label={badgeTitle[key]}
              />
            ))}
          </Tabs>
        </Box>
        {section && (
          <Box
            role="tabpanel"
            id={`${id}-panel`}
            aria-labelledby={`${id}-${section}`}
            sx={{ flex: 1, minHeight: 0, overflow: 'auto', p: { xs: 2, sm: 3 } }}
          >
            {issue && <Alert severity="info">{issue.message}</Alert>}
            {section === 'vulnerabilities' && data && <Vulnerabilities data={data} />}
            {section === 'configuration' && data && <Configuration data={data} />}
          </Box>
        )}
      </Drawer>
    </>
  );
}

type ContainerReport = ReportData['containers'][number];

function containerStatus({ report, findings, imageMatch }: ContainerReport, issue?: ReportIssue) {
  if (imageMatch === 'tag-only') return 'Running image unverified';
  if (!report) return issue ? 'Report status unavailable' : 'No vulnerability report available';
  if (findings.length === 0) return 'Scan completed with no findings';
  return `${findings.length} ${findings.length === 1 ? 'finding' : 'findings'}`;
}

function ImageReference({ image }: { image: string }) {
  const [repository, digest] = image.split('@');
  const name = repository.split('/').pop();
  const shortDigest = digest && (digest.length > 19 ? `${digest.slice(0, 19)}…` : digest);
  const shortImage = shortDigest ? `${name}@${shortDigest}` : name;
  return (
    <Box sx={{ minWidth: 0, overflowWrap: 'anywhere' }}>
      <Typography variant="body2" component="code">
        {shortImage}
      </Typography>
      {shortImage !== image && (
        <Box component="details" sx={{ mt: 0.5 }}>
          <Typography
            component="summary"
            variant="caption"
            sx={{ cursor: 'pointer', color: 'primary.main' }}
          >
            Full image reference
          </Typography>
          <Typography component="code" variant="body2" sx={{ display: 'block', mt: 0.5 }}>
            {image}
          </Typography>
        </Box>
      )}
    </Box>
  );
}

function Vulnerabilities({ data }: { data: ReportData }) {
  const containerLabelId = useId();
  const [selectedContainer, setSelectedContainer] = useState('');
  const { containers, vulnerabilityIssue } = data;
  const selected =
    containers.find(entry => entry.container.name === selectedContainer) ??
    containers.find(entry => entry.imageMatch === 'matched' && entry.findings.length > 0) ??
    containers.find(entry => entry.imageMatch === 'matched') ??
    containers.find(entry => entry.report) ??
    containers[0];
  return (
    <Stack spacing={2}>
      {vulnerabilityIssue && <Alert severity="info">{vulnerabilityIssue.message}</Alert>}
      {selected && (
        <>
          {containers.length > 1 && (
            <TextField
              id={containerLabelId}
              select
              label="Container"
              size="small"
              value={selected.container.name}
              onChange={event => setSelectedContainer(event.target.value)}
              SelectProps={{ native: true }}
              sx={{ alignSelf: 'flex-start', width: '100%', maxWidth: 440 }}
            >
              {containers.map(entry => (
                <option key={entry.container.name} value={entry.container.name}>
                  {entry.container.name}
                  {entry.container.init ? ' (init)' : ''} ·{' '}
                  {containerStatus(entry, vulnerabilityIssue)}
                </option>
              ))}
            </TextField>
          )}
          <ContainerFindings data={data} selected={selected} />
        </>
      )}
    </Stack>
  );
}

function ContainerFindings({ data, selected }: { data: ReportData; selected: ContainerReport }) {
  const { container, report, findings, imageMatch } = selected;
  const scanned = report && scannedImage(report);
  const image = scanned
    ? `${scanned.repository}${scanned.tag ? `:${scanned.tag}` : ''}${
        scanned.digest ? `@${scanned.digest}` : ''
      }`
    : container.image;
  const location = report && reportLocation(data.cluster, report);
  const operation = data.rescans.find(entry =>
    location
      ? entry.location.key === location.key &&
        (entry.original.metadata.uid === report.metadata.uid ||
          updatedReport(entry)?.metadata.uid === report.metadata.uid)
      : reportContainer(entry.original) === container.name
  );
  return (
    <>
      <Paper variant="outlined" sx={{ p: 1.5, minWidth: 0 }}>
        <Stack
          direction="row"
          flexWrap="wrap"
          useFlexGap
          spacing={1.5}
          alignItems="flex-start"
          justifyContent="space-between"
        >
          <Stack spacing={0.5} sx={{ minWidth: 0, flex: '1 1 240px' }}>
            <Typography component="h3" variant="subtitle2" sx={{ overflowWrap: 'anywhere' }}>
              {container.name}
              {container.init ? ' (init)' : ''}
            </Typography>
            <ImageReference image={image} />
            <Typography variant="body2" color="text.secondary">
              {containerStatus(selected, data.vulnerabilityIssue)}
            </Typography>
          </Stack>
          {report && <ReportRescanAction cluster={data.cluster} report={report} />}
        </Stack>
      </Paper>
      {operation && (
        <ReportRescanStatus
          operation={operation}
          showingPreviousFindings={
            isRescanPending(operation) && report?.metadata.uid === operation.original.metadata.uid
          }
          matchedCurrentImage={imageMatch === 'matched'}
        />
      )}
      {imageMatch === 'tag-only' && (
        <Alert severity="info">
          Tag-only report findings are shown for reference and excluded from the badge count.
        </Alert>
      )}
      {findings.length > 0 && <VulnerabilityResults findings={findings} compact />}
    </>
  );
}

function Configuration({ data }: { data: ReportData }) {
  return (
    <Stack spacing={2}>
      {data.configIssue && <Alert severity="info">{data.configIssue.message}</Alert>}
      {data.lastConfigReport && (
        <Alert severity="info">
          Showing the last configuration audit for this report source. Coverage of the current
          workload spec is unverified.
          {data.lastConfigReport.report.updateTimestamp && (
            <Typography variant="body2">
              Last audit: {data.lastConfigReport.report.updateTimestamp}
            </Typography>
          )}
        </Alert>
      )}
      {!data.lastConfigReport && !data.configIssue && (
        <Typography>No configuration audit report available.</Typography>
      )}
      {data.lastConfigReport && data.checks.length === 0 && (
        <Typography>The last audit reported no failed configuration checks.</Typography>
      )}
      {data.checks.length > 0 && (
        <Table
          data={data.checks}
          columns={[
            {
              header: 'Severity',
              accessorKey: 'severity',
              Cell: ({ row }) => makeSeverityLabel(row.original.severity),
            },
            { header: 'Check', accessorKey: 'checkID' },
            {
              header: 'Scope',
              accessorFn: (check: ConfigAuditReportReportChecks) =>
                check.scope ? `${check.scope.type}: ${check.scope.value}` : 'Workload',
            },
            {
              header: 'Description',
              accessorFn: (check: ConfigAuditReportReportChecks) =>
                check.messages?.join(' ') || check.description || check.title,
            },
            { header: 'Remediation', accessorKey: 'remediation' },
          ]}
        />
      )}
    </Stack>
  );
}
