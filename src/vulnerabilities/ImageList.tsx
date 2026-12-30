import {
  DateLabel,
  SectionBox,
  Table as HeadlampTable,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Box, Stack } from '@mui/material';
import type { aggregateImages } from './findings';
import { ReportLink, SBOMLink, SeverityBoxes } from './ResourceList';

type ImageRow = ReturnType<typeof aggregateImages>[number];

export default function ImageListView({ images }: { images: ImageRow[] }) {
  return (
    <>
      <h5>{images.length} image scans</h5>
      <SectionBox>
        <HeadlampTable
          data={images}
          columns={[
            { header: 'Image', accessorKey: 'image' },
            {
              header: 'Workloads',
              accessorFn: ({ reports }: ImageRow) => (
                <Stack spacing={1}>
                  {reports.map(scan => (
                    <Box key={JSON.stringify([scan.namespace, scan.reportName])}>
                      <ReportLink scan={scan} />
                    </Box>
                  ))}
                </Stack>
              ),
            },
            {
              header: 'Namespaces',
              accessorFn: ({ namespaces }: ImageRow) => (
                <Stack spacing={1}>
                  {namespaces.map(namespace => (
                    <Box key={namespace}>{namespace}</Box>
                  ))}
                </Stack>
              ),
              gridTemplate: 'max-content',
            },
            {
              header: 'Last scan',
              accessorFn: (row: ImageRow) => <DateLabel date={row.lastScan} />,
              gridTemplate: 'max-content',
            },
            {
              header: 'Vulnerabilities',
              accessorFn: (row: ImageRow) => <SeverityBoxes idsBySeverity={row.idsBySeverity} />,
            },
            {
              header: 'SBOM',
              Cell: ({ row }) => {
                const reports = row.original.reports.filter(scan => scan.sbomName);
                if (reports.length <= 1) return reports[0] ? <SBOMLink scan={reports[0]} /> : null;
                return (
                  <Stack spacing={1}>
                    {reports.map(scan => (
                      <Box key={JSON.stringify([scan.namespace, scan.reportName])}>
                        {scan.namespace ? `${scan.namespace} / ` : ''}
                        {scan.reportName} <SBOMLink scan={scan} />
                      </Box>
                    ))}
                  </Stack>
                );
              },
              gridTemplate: 'min-content',
            },
          ]}
        />
      </SectionBox>
    </>
  );
}
