import {
  DateLabel,
  Link as HeadlampLink,
  SectionBox,
  Table as HeadlampTable,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Box, Stack, Tooltip } from '@mui/material';
import { makeNamespaceLink } from '../common/NamespaceLink';
import { RoutingPath } from '../index';
import type { Scan } from './findings';
import { clusterScope, imageIdentitiesByLabel, severityCounts } from './findings';

const severityColors = {
  Critical: 'purple',
  High: 'red',
  Medium: 'orange',
  Low: 'yellow',
} as const;

type DisplaySeverity = keyof typeof severityColors;

export function SeverityBoxes({
  counts,
  idsBySeverity,
}: {
  counts?: Record<DisplaySeverity, number>;
  idsBySeverity?: ReadonlyMap<string, string[]>;
}) {
  return (
    <Stack direction="row" spacing={1}>
      {(Object.keys(severityColors) as DisplaySeverity[]).map(severity => {
        const ids = idsBySeverity?.get(severity) ?? [];
        const count = counts?.[severity] ?? ids.length;
        return (
          <Tooltip
            key={severity}
            title={
              ids.length ? (
                <>
                  <div style={{ fontSize: 'smaller' }}>{severity}</div>
                  <br />
                  <Stack spacing={1} sx={{ whiteSpace: 'normal', textAlign: 'left' }}>
                    {ids.map(id => (
                      <div key={id}>{id}</div>
                    ))}
                  </Stack>
                </>
              ) : (
                severity
              )
            }
          >
            <Box
              aria-label={`${count} ${severity}`}
              sx={{
                borderLeft: 2,
                borderTop: 1,
                borderRight: 1,
                borderBottom: 1,
                borderColor: `gray gray gray ${severityColors[severity]}`,
                textAlign: 'center',
                width: 25,
              }}
            >
              {count}
            </Box>
          </Tooltip>
        );
      })}
    </Stack>
  );
}

export function ReportLink({ scan, label = scan.reportName }: { scan: Scan; label?: string }) {
  return (
    <HeadlampLink
      routeName={RoutingPath.TrivyVulnerabilityReportDetails}
      params={{ name: scan.reportName, namespace: scan.namespace ?? '-' }}
    >
      {label}
    </HeadlampLink>
  );
}

export function SBOMLink({ scan }: { scan: Scan }) {
  return scan.sbomName ? (
    <HeadlampLink
      routeName={RoutingPath.SbomReportDetail}
      aria-label={`SBOM for ${scan.reportName}`}
      params={{ name: scan.sbomName, namespace: scan.namespace ?? '-' }}
    >
      SBOM
    </HeadlampLink>
  ) : null;
}

export default function ResourceView({ scans }: { scans: Scan[] }) {
  const labels = imageIdentitiesByLabel(scans, scan => scan.resourceImage);
  return (
    <SectionBox sx={{ pt: 1 }}>
      <HeadlampTable
        data={scans}
        columns={[
          {
            header: 'Name',
            accessorKey: 'resourceName',
            Cell: ({ row }) => <ReportLink scan={row.original} label={row.original.resourceName} />,
            gridTemplate: 'auto',
          },
          { header: 'Container', accessorKey: 'container', gridTemplate: 'auto' },
          { header: 'Kind', accessorKey: 'kind', gridTemplate: 'min-content' },
          {
            header: 'Namespace',
            accessorFn: (scan: Scan) => scan.namespace ?? clusterScope,
            Cell: ({ row }) =>
              row.original.namespace ? makeNamespaceLink(row.original.namespace) : clusterScope,
            gridTemplate: 'auto',
          },
          {
            header: 'Image',
            accessorFn: (scan: Scan) =>
              labels.get(scan.resourceImage)?.size > 1 ? scan.image.label : scan.resourceImage,
          },
          {
            header: 'CVE',
            accessorFn: (scan: Scan) => <SeverityBoxes counts={severityCounts(scan.findings)} />,
          },
          {
            header: 'Age',
            accessorFn: (scan: Scan) => <DateLabel date={scan.createdAt} />,
            gridTemplate: 'min-content',
          },
          {
            header: 'SBOM',
            Cell: ({ row }) => <SBOMLink scan={row.original} />,
            gridTemplate: 'min-content',
          },
        ]}
      />
    </SectionBox>
  );
}
