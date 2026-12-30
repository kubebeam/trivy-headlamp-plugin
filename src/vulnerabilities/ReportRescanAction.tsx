import { Alert, Button, Stack, Typography } from '@mui/material';
import { useEffect, useState } from 'react';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';
import type { RescanOperation } from './reportRescan';
import {
  canRescanReport,
  checkRescanPermission,
  isRescanPending,
  refreshRescanReport,
  reportLocation,
  startRescan,
  useReportRescans,
} from './reportRescan';

type Permission = 'checking' | 'allowed' | 'denied' | 'error';

export function ReportRescanAction({
  cluster,
  report,
}: {
  cluster: string;
  report: VulnerabilityReport;
}) {
  const location = reportLocation(cluster, report);
  if (!location || !canRescanReport(report)) return null;
  return (
    <RescanAction
      key={JSON.stringify([location.key, report.metadata.uid])}
      location={location}
      report={report}
    />
  );
}

function RescanAction({
  location,
  report,
}: {
  location: NonNullable<ReturnType<typeof reportLocation>>;
  report: VulnerabilityReport;
}) {
  const { cluster, namespace, name, version, key } = location;
  const operation = useReportRescans().get(key);
  const pending = isRescanPending(operation);
  const needsRefresh =
    operation?.phase === 'error' &&
    operation.refreshable &&
    report.metadata.uid === operation.original.metadata.uid &&
    report.metadata.resourceVersion === operation.original.metadata.resourceVersion;
  const [permission, setPermission] = useState<Permission>('checking');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let active = true;
    if (pending) return;
    setPermission('checking');
    checkRescanPermission(cluster, namespace, name, version).then(
      allowed => {
        if (active) setPermission(allowed ? 'allowed' : 'denied');
      },
      () => {
        if (active) setPermission('error');
      }
    );
    return () => {
      active = false;
    };
  }, [cluster, namespace, name, version, attempt, pending]);

  return (
    <Stack spacing={1} alignItems="flex-start">
      <Button
        variant="outlined"
        size="small"
        disabled={pending || needsRefresh || permission !== 'allowed'}
        onClick={() => {
          if (!pending && !needsRefresh && permission === 'allowed')
            void startRescan(cluster, report);
        }}
      >
        Re-scan report
      </Button>
      {!pending && permission === 'checking' && (
        <Typography variant="body2" role="status">
          Checking rescan permission…
        </Typography>
      )}
      {!pending && permission === 'denied' && (
        <Typography variant="body2">You need patch permission on this report.</Typography>
      )}
      {!pending && permission === 'error' && (
        <Alert
          severity="warning"
          action={
            <Button color="inherit" size="small" onClick={() => setAttempt(attempt + 1)}>
              Retry
            </Button>
          }
        >
          Could not check rescan permission.
        </Alert>
      )}
    </Stack>
  );
}

export function ReportRescanStatus({
  operation,
  showingPreviousFindings = false,
  onRefresh,
  matchedCurrentImage = true,
}: {
  operation?: RescanOperation;
  showingPreviousFindings?: boolean;
  onRefresh?: () => void;
  matchedCurrentImage?: boolean;
}) {
  const previousFindings = showingPreviousFindings ? ' Showing the previous findings.' : '';
  switch (operation?.phase) {
    case 'submitting':
      return (
        <Alert severity="info" role="status">
          Requesting a rescan…{previousFindings}
        </Alert>
      );
    case 'waiting':
      return (
        <Alert severity="info" role="status">
          {operation.uncertain
            ? 'The request outcome is unknown. Checking for a replacement report…'
            : 'Waiting for Trivy Operator to generate a new report…'}
          {previousFindings}
        </Alert>
      );
    case 'completed':
      return (
        <Alert severity="success" role="status">
          {matchedCurrentImage
            ? 'Trivy Operator generated a new report.'
            : 'Trivy Operator generated a new report. It has not been matched to the current image.'}
        </Alert>
      );
    case 'error':
      return (
        <Alert
          severity="warning"
          action={
            operation.refreshable && (
              <Button
                color="inherit"
                size="small"
                onClick={() => {
                  void refreshRescanReport(operation).finally(() => onRefresh?.());
                }}
              >
                Refresh report
              </Button>
            )
          }
        >
          {operation.message}
        </Alert>
      );
    case 'refreshing':
      return (
        <Alert severity="info" role="status">
          Refreshing report…
        </Alert>
      );
    case 'refreshed':
      return operation.current ? null : (
        <Alert severity="info" role="status">
          This report is no longer available for this workload.
        </Alert>
      );
    default:
      return null;
  }
}
