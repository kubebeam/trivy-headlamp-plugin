/* 
  Show vulnerability scan results for a workload. 
*/
import { ApiProxy, Utils } from '@kinvolk/headlamp-plugin/lib';
import { NameValueTable, SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert, Button, LinearProgress } from '@mui/material';
import React from 'react';
import { useLocation, useParams } from 'react-router';
import { clustervulnerabilityreportClass } from '../model';
import { VulnerabilityReport } from '../types/VulnerabilityReport';
import { getCVESummary } from './CVESummary';
import {
  isRescanPending,
  readReport,
  reportAccessDenied,
  reportCollectionPath,
  reportKey,
  statusOf,
  updatedReport,
  useReportRescans,
} from './reportRescan';
import { ReportRescanAction, ReportRescanStatus } from './ReportRescanAction';
import { getImage } from './util';
import { VulnerabilityResults } from './VulnerabilityResults';

export function VulnerabilityReportDetails() {
  const { name, namespace } = useParams<{ name: string; namespace: string }>();
  const { pathname } = useLocation();
  const cluster = Utils.getCluster(pathname);
  const key = JSON.stringify([cluster, namespace, name]);
  if (!name || !namespace) return null;
  if (namespace === '-') return <ClusterReport key={key} cluster={cluster ?? ''} name={name} />;
  if (!cluster) return null;
  return <NamespacedReport key={key} cluster={cluster} namespace={namespace} name={name} />;
}

function ClusterReport({ cluster, name }: { cluster: string; name: string }) {
  const [report, setReport] = React.useState<VulnerabilityReport>();
  clustervulnerabilityreportClass.useApiGet(
    item => setReport(item?.jsonData),
    name,
    undefined,
    undefined,
    { cluster }
  );
  return report ? <ReportDetails vulnerabilityReport={report} /> : <div />;
}

function NamespacedReport({
  cluster,
  name,
  namespace,
}: {
  cluster: string;
  name: string;
  namespace: string;
}) {
  const operation = useReportRescans().get(reportKey(cluster, namespace, name));
  const [refreshCount, setRefreshCount] = React.useState(0);
  const [watchUnavailable, setWatchUnavailable] = React.useState(false);
  const refresh = () => setRefreshCount(count => count + 1);
  const changed = updatedReport(operation);
  const replacementUid = operation?.phase === 'completed' ? changed?.metadata.uid : undefined;
  const [loaded, setLoaded] = React.useState<{ report?: VulnerabilityReport; status?: number }>({});

  React.useEffect(() => {
    let active = true;
    setWatchUnavailable(false);
    const markWatchUnavailable = () => {
      if (active) setWatchUnavailable(true);
    };
    let cancelWatch: (() => void) | undefined;
    const collection = reportCollectionPath('v1alpha1', namespace);
    const path = `${collection}/${encodeURIComponent(name)}`;
    readReport(cluster, path).then(
      report => {
        if (!active) return;
        setLoaded({ report, status: report.metadata.deletionTimestamp ? 404 : undefined });
        const query = new URLSearchParams({ watch: '1', fieldSelector: `metadata.name=${name}` });
        if (report.metadata.resourceVersion)
          query.set('resourceVersion', report.metadata.resourceVersion);
        cancelWatch = ApiProxy.stream<{ type: string; object?: VulnerabilityReport }>(
          `${collection}?${query}`,
          ({ type, object }) => {
            if (type === 'ERROR') {
              markWatchUnavailable();
              return;
            }
            if (
              !active ||
              object?.metadata?.name !== name ||
              object.metadata.namespace !== namespace
            )
              return;
            if (type === 'ADDED' || type === 'MODIFIED') {
              if (object.report && !object.metadata.deletionTimestamp)
                setLoaded({ report: object });
            } else if (type === 'DELETED') {
              setLoaded(previous =>
                previous.report?.metadata.uid === object.metadata.uid
                  ? { report: previous.report, status: 404 }
                  : previous
              );
            }
          },
          { cluster, isJson: true, reconnectOnFailure: false, failCb: markWatchUnavailable }
        ).cancel;
      },
      error => {
        if (active) setLoaded({ status: statusOf(error) || 500 });
      }
    );
    return () => {
      active = false;
      cancelWatch?.();
    };
  }, [cluster, namespace, name, refreshCount, replacementUid]);

  const pending = isRescanPending(operation);
  const { report, status } = loaded;
  const current = !status || (status === 404 && pending) ? report : undefined;
  const awaitingReplacement =
    operation?.phase === 'completed' && current?.metadata.uid === operation.original.metadata.uid;
  const operationMatches =
    !current ||
    current.metadata.uid === operation?.original.metadata.uid ||
    current.metadata.uid === changed?.metadata.uid;
  const progress =
    operationMatches && !reportAccessDenied(status) ? (
      awaitingReplacement ? (
        <LinearProgress aria-label="Loading replacement report" />
      ) : (
        <ReportRescanStatus
          operation={operation}
          showingPreviousFindings={
            pending && !!current && current.metadata.uid === operation?.original.metadata.uid
          }
          onRefresh={refresh}
        />
      )
    ) : null;

  if (!current) {
    return (
      <SectionBox title="Workload scan" backLink>
        {progress}
        {(!pending || reportAccessDenied(status)) && (
          <ReportLoadStatus
            status={status}
            refresh={
              operation?.phase === 'error' && operation.refreshable && !reportAccessDenied(status)
                ? undefined
                : refresh
            }
          />
        )}
      </SectionBox>
    );
  }
  return (
    <ReportDetails
      vulnerabilityReport={current}
      action={
        <React.Fragment key="report-actions">
          {!awaitingReplacement && <ReportRescanAction cluster={cluster} report={current} />}
          {(awaitingReplacement ||
            (watchUnavailable && !pending && operation?.phase !== 'error')) && (
            <Button onClick={refresh}>Refresh report</Button>
          )}
        </React.Fragment>
      }
      status={progress}
    />
  );
}

function ReportLoadStatus({ status, refresh }: { status?: number; refresh?: () => void }) {
  if (!status) return <LinearProgress aria-label="Loading vulnerability report" />;
  const message =
    status === 403 || status === 401
      ? 'Access denied when reading this vulnerability report.'
      : status === 404
      ? 'This vulnerability report is no longer available.'
      : 'Could not load this vulnerability report.';
  return (
    <Alert severity="warning" action={refresh && <Button onClick={refresh}>Refresh report</Button>}>
      {message}
    </Alert>
  );
}

function ReportDetails({
  vulnerabilityReport,
  action,
  status,
}: {
  vulnerabilityReport: VulnerabilityReport;
  action?: React.ReactNode;
  status?: React.ReactNode;
}) {
  return (
    <>
      <SectionBox
        title="Workload scan"
        backLink
        headerProps={{ actions: action ? [action] : undefined, headerStyle: 'subsection' }}
      >
        {status}
        <NameValueTable
          rows={[
            {
              name: 'Workload',
              value: vulnerabilityReport.metadata.labels?.['trivy-operator.resource.name'],
            },
            {
              name: 'Container',
              value: vulnerabilityReport.metadata.labels?.['trivy-operator.container.name'],
            },
            {
              name: 'Kind',
              value: vulnerabilityReport.metadata.labels?.['trivy-operator.resource.kind'],
            },
            {
              name: 'Namespace',
              value: vulnerabilityReport.metadata.namespace,
            },
            {
              name: 'Image',
              value: getImage(vulnerabilityReport),
            },
            {
              name: 'OS',
              value:
                vulnerabilityReport.report.os &&
                `${vulnerabilityReport.report.os.family}:${vulnerabilityReport.report.os.name}`,
            },
            {
              name: 'Age',
              value: vulnerabilityReport.metadata.creationTimestamp,
            },
            {
              name: 'CVE',
              value: getCVESummary(vulnerabilityReport),
            },
          ]}
        />
      </SectionBox>
      <SectionBox title="Results">
        <VulnerabilityResults findings={vulnerabilityReport.report.vulnerabilities} />
      </SectionBox>
    </>
  );
}
