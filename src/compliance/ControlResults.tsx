/* 
  Information about a control and failed workloads. 
*/
import {
  Link as HeadlampLink,
  NameValueTable,
  SectionBox,
  Table,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { ReportListContent, useCombinedReportList } from '../common/ReportList';
import { getURLSegments } from '../common/url';
import { RoutingPath } from '../index';
import {
  clusterconfigauditreportClass,
  clusterinfraassessmentreportClass,
  clusterrbacassessmentreportClass,
  configauditreportClass,
  infraassessmentreportClass,
  rbacassessmentreportClass,
} from '../model';
import { ConfigAuditReport } from '../types/ConfigAuditReport';
import { ConfigAuditReportReportChecks } from '../types/ConfigAuditReportReportChecks';
import { InfraAssessmentReport } from '../types/InfraAssessmentReport';
import { RbacAssessmentReport } from '../types/RbacAssessmentReport';
import { normalizeCheckID } from './checkID';
import { getRBACResource } from './RbacAssessmentList';

type Report = ConfigAuditReport | RbacAssessmentReport | InfraAssessmentReport;
type FailedResource = { report: Report; routeName: string };

export function ControlResults() {
  const [controlID] = getURLSegments(-1);

  // A check can be reported by any of these, depending on the resource it is about.
  const sources = [
    {
      routeName: RoutingPath.ConfigAuditReportDetail,
      result: useCombinedReportList<Report>(configauditreportClass, clusterconfigauditreportClass),
    },
    {
      routeName: RoutingPath.RbacAssessmentReportDetail,
      result: useCombinedReportList<Report>(
        rbacassessmentreportClass,
        clusterrbacassessmentreportClass
      ),
    },
    {
      routeName: RoutingPath.InfraAssessmentReportDetail,
      result: useCombinedReportList<Report>(
        infraassessmentreportClass,
        clusterinfraassessmentreportClass
      ),
    },
  ];
  const results = sources.map(source => source.result);
  const result = {
    reports: results.flatMap(r => r.reports),
    hasResults: results.some(r => r.hasResults),
    loading: results.some(r => r.loading),
    errors: Array.from(new Set(results.flatMap(r => r.errors))),
  };

  const wantedID = normalizeCheckID(controlID);
  const matchesControl = (check: ConfigAuditReportReportChecks) =>
    normalizeCheckID(check.checkID) === wantedID;

  // Reports can include passed checks, depending on the operator configuration.
  const failedResources: FailedResource[] = sources.flatMap(({ routeName, result }) =>
    result.reports
      .filter(r => r.report.checks?.some(check => matchesControl(check) && !check.success))
      .map(report => ({ report, routeName }))
  );
  // Any report with this check can describe it, also when no resource fails it.
  const firstCheck = result.reports.flatMap(r => r.report.checks ?? []).find(matchesControl);

  return (
    <>
      <SectionBox
        title={firstCheck?.title ? `${controlID}: ${firstCheck.title}` : controlID}
        backLink
      >
        <NameValueTable
          rows={[
            {
              name: 'ID',
              value: controlID,
            },
            {
              name: 'Category',
              value: firstCheck?.category,
            },
            {
              name: 'Description',
              value: firstCheck?.description,
            },
            {
              name: 'Remediation',
              value: firstCheck?.remediation,
            },
          ]}
        />
      </SectionBox>

      <ReportListContent result={result}>
        <SectionBox title="Failed Resources">
          <Table
            data={failedResources}
            columns={[
              {
                header: 'Name',
                accessorFn: ({ report }: FailedResource) =>
                  getRBACResource(report as RbacAssessmentReport) ?? report.metadata.name,
                Cell: ({ cell, row }: any) => {
                  return (
                    <HeadlampLink
                      routeName={row.original.routeName}
                      params={{
                        name: row.original.report.metadata.name,
                        namespace: row.original.report.metadata.namespace ?? '-',
                      }}
                    >
                      {cell.getValue()}
                    </HeadlampLink>
                  );
                },
              },
              {
                header: 'Kind',
                accessorFn: ({ report }: FailedResource) =>
                  report.metadata.labels['trivy-operator.resource.kind'],
              },
              {
                header: 'Namespace',
                accessorFn: ({ report }: FailedResource) => report.metadata.namespace,
              },
            ]}
          />
        </SectionBox>
      </ReportListContent>
    </>
  );
}
