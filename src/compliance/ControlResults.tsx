/* 
  Information about a control and failed workloads. 
*/
import {
  Link as HeadlampLink,
  NameValueTable,
  SectionBox,
  Table,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { ReportListContent, useReportList } from '../common/ReportList';
import { getURLSegments } from '../common/url';
import { RoutingPath } from '../index';
import { configauditreportClass } from '../model';
import { ConfigAuditReport } from '../types/ConfigAuditReport';
import { ConfigAuditReportReportChecks } from '../types/ConfigAuditReportReportChecks';
import { normalizeCheckID } from './checkID';

export function ControlResults() {
  const [controlID] = getURLSegments(-1);

  const result = useReportList<ConfigAuditReport>(configauditreportClass, 'namespaced');

  const wantedID = normalizeCheckID(controlID);
  const matchesControl = (check: ConfigAuditReportReportChecks) =>
    normalizeCheckID(check.checkID) === wantedID;

  // Reports can include passed checks, depending on the operator configuration.
  const resourceList = result.reports.filter(r =>
    r.report.checks?.some(check => matchesControl(check) && !check.success)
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
            data={resourceList}
            columns={[
              {
                header: 'Name',
                accessorFn: (report: ConfigAuditReport) =>
                  report.metadata.labels['trivy-operator.resource.name'],
                Cell: ({ cell, row }: any) => {
                  return (
                    <HeadlampLink
                      routeName={RoutingPath.ConfigAuditReportDetail}
                      params={{
                        name: row.original.metadata.name,
                        namespace: row.original.metadata.namespace,
                      }}
                    >
                      {cell.getValue()}
                    </HeadlampLink>
                  );
                },
              },
              {
                header: 'Kind',
                accessorFn: (report: ConfigAuditReport) =>
                  report.metadata.labels['trivy-operator.resource.kind'],
              },
              {
                header: 'Namespace',
                accessorKey: 'metadata.namespace',
              },
            ]}
          />
        </SectionBox>
      </ReportListContent>
    </>
  );
}
