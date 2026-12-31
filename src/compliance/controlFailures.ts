import { ClusterComplianceReportStatus } from '../types/ClusterComplianceReportStatus';

/**
 * Number of failures per control ID, or undefined when Trivy has not calculated
 * the report yet. Trivy fills either the summary or the detail report, depending
 * on the report type. Controls without checks have no number of failures.
 */
export function getControlFailures(
  status?: ClusterComplianceReportStatus
): Map<string, number | undefined> | undefined {
  if (status?.summaryReport?.controlCheck) {
    return new Map(status.summaryReport.controlCheck.map(({ id, totalFail }) => [id, totalFail]));
  }
  if (status?.detailReport?.results) {
    return new Map(
      status.detailReport.results.map(({ id, checks }) => [
        id,
        checks?.length ? checks.filter(check => !check.success).length : undefined,
      ])
    );
  }
  return undefined;
}
