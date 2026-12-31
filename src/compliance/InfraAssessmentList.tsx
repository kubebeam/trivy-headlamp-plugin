import {
  Link as HeadlampLink,
  SectionBox,
  Table as HeadlampTable,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { getControlSummary } from '../common/ControlSummary';
import { ReportListContent, useCombinedReportList } from '../common/ReportList';
import { RoutingPath } from '../index';
import { clusterinfraassessmentreportClass, infraassessmentreportClass } from '../model';
import { InfraAssessmentReport } from '../types/InfraAssessmentReport';

export function InfraAssessmentReportList() {
  const result = useCombinedReportList<InfraAssessmentReport>(
    infraassessmentreportClass,
    clusterinfraassessmentreportClass
  );
  const infraAssessmentReports = result.reports;

  return (
    <ReportListContent result={result}>
      <SectionBox sx={{ pt: 1 }}>
        <HeadlampTable
          data={infraAssessmentReports}
          columns={[
            {
              header: 'Name',
              accessorKey: 'metadata.name',
              Cell: ({ cell, row }: any) => {
                return (
                  <HeadlampLink
                    routeName={RoutingPath.InfraAssessmentReportDetail}
                    params={{
                      name: cell.getValue(),
                      namespace: row.original.metadata.namespace ?? '-',
                    }}
                  >
                    {cell.getValue()}
                  </HeadlampLink>
                );
              },
              gridTemplate: 'auto',
            },
            {
              header: 'Namespace',
              accessorKey: 'metadata.namespace',
            },
            {
              header: 'Results',
              accessorFn: (report: InfraAssessmentReport) =>
                getControlSummary(report.report.summary),
            },
          ]}
        />
      </SectionBox>
    </ReportListContent>
  );
}
