import { K8s } from '@kinvolk/headlamp-plugin/lib';
import {
  EmptyContent,
  SectionBox,
  Table as HeadlampTable,
  Tabs as HeadlampTabs,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Alert,
  Autocomplete,
  Box,
  Button,
  Link,
  Paper,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import { useMemo, useState } from 'react';
import { ReportListContent, useReportList } from '../common/ReportList';
import { makeSeverityLabel } from '../common/SeverityLabel';
import { TrivySettings, useLocalStorage } from '../common/webStorage';
import { clustervulnerabilityreportClass, vulnerabilityreportClass } from '../model';
import type { ClusterVulnerabilityReport } from '../types/ClusterVulnerabilityReport';
import type { VulnerabilityReport } from '../types/VulnerabilityReport';
import type { Filters } from './findings';
import {
  aggregateCVEs,
  aggregateImages,
  emptyFilters,
  filterOptions,
  filterScans,
  makeScans,
  summarize,
} from './findings';
import ImageListView from './ImageList';
import { Overview } from './Overview';
import ResourceView from './ResourceList';

export function VulnerabilityList() {
  const cluster = K8s.useCluster();
  return cluster ? (
    <Vulnerabilities key={cluster} />
  ) : (
    <EmptyContent>Select a cluster to view vulnerability reports.</EmptyContent>
  );
}

const tabs = ['Overview', 'CVE', 'Resources', 'Images'] as const;
const oldTabs = ['CVE', 'Resources', 'Images'] as const;
type Tab = (typeof tabs)[number];
const filterLabels = {
  namespace: 'Namespace',
  workload: 'Workload',
  image: 'Image',
  severity: 'Severity',
  fix: 'Fix availability',
} satisfies Record<keyof Filters, string>;
const filterFields = Object.keys(filterLabels) as (keyof Filters)[];

function Vulnerabilities() {
  const [savedTab, setSavedTab] = useLocalStorage<Tab | number>(
    TrivySettings.VulnerabilityTab,
    'Overview'
  );
  const selectedTab = typeof savedTab === 'number' ? oldTabs[savedTab] : savedTab;
  const [filters, setFilters] = useState(emptyFilters);
  const namespaced = useReportList<VulnerabilityReport>(vulnerabilityreportClass, 'namespaced');
  const cluster = useReportList<ClusterVulnerabilityReport>(
    clustervulnerabilityreportClass,
    'cluster-scoped'
  );
  const reports = useMemo(
    () => [
      ...makeScans(namespaced.reports, 'namespaced'),
      ...makeScans(cluster.reports, 'cluster-scoped'),
    ],
    [namespaced.reports, cluster.reports]
  );
  const options = useMemo(() => filterOptions(reports), [reports]);
  const selectedOptions = useMemo(
    () =>
      Object.fromEntries(
        filterFields.map(field => [
          field,
          options[field].filter(option => filters[field].includes(option.value)),
        ])
      ) as typeof options,
    [filters, options]
  );
  const hasUnavailableFilters = filterFields.some(
    field => selectedOptions[field].length < filters[field].length
  );
  const filtered = useMemo(() => filterScans(reports, filters), [reports, filters]);
  const summary = useMemo(() => summarize(filtered), [filtered]);
  const cves = useMemo(() => aggregateCVEs(filtered), [filtered]);
  const images = useMemo(() => aggregateImages(filtered), [filtered]);
  const hasFilters = filterFields.some(field => filters[field].length > 0);
  const loading = namespaced.loading || cluster.loading;
  const errors = [...namespaced.errors, ...cluster.errors];
  const clearFilters = () => setFilters(emptyFilters);
  const activeFilterLabels = filterFields.flatMap(field => {
    const values = selectedOptions[field].map(option => option.label);
    const unavailable = filters[field].length - values.length;
    if (unavailable) values.push(`${unavailable} unavailable`);
    return values.length ? [`${filterLabels[field]}: ${values.join(', ')}`] : [];
  });
  const emptyState = summary.total === 0 && (
    <EmptyContent>
      {loading
        ? 'Waiting for more reports…'
        : filtered.length === 0
        ? 'No reports match the selected filters.'
        : 'No vulnerability findings in the available reports.'}
    </EmptyContent>
  );
  const tables = [
    <CVEView rows={cves} scanCount={filtered.length} />,
    <ResourceView scans={filtered} />,
    <ImageListView images={images} />,
  ];

  return (
    <>
      <h1>Vulnerabilities</h1>
      <ReportListContent
        result={{
          reports,
          loading,
          errors,
          hasResults: namespaced.hasResults || cluster.hasResults,
        }}
      >
        <HeadlampTabs
          defaultIndex={Math.max(tabs.indexOf(selectedTab), 0)}
          onTabChanged={index => setSavedTab(tabs[index])}
          tabs={tabs.map((label, index) => ({
            label,
            component:
              index === 0 ? (
                <Stack spacing={2}>
                  <Paper
                    component="section"
                    aria-label="Report filters"
                    variant="outlined"
                    sx={{ p: { xs: 1.5, sm: 2 } }}
                  >
                    <Stack
                      direction="row"
                      alignItems="center"
                      justifyContent="space-between"
                      spacing={1}
                      sx={{ mb: 1.5 }}
                    >
                      <Typography component="h2" variant="subtitle2">
                        Report filters
                      </Typography>
                      <Button size="small" disabled={!hasFilters} onClick={clearFilters}>
                        Clear filters
                      </Button>
                    </Stack>
                    <Box
                      sx={{
                        display: 'grid',
                        gap: 1.5,
                        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 150px), 1fr))',
                      }}
                    >
                      {filterFields.map(field => (
                        <Autocomplete
                          key={field}
                          multiple
                          size="small"
                          limitTags={2}
                          options={options[field]}
                          getOptionKey={option => option.value}
                          value={selectedOptions[field]}
                          isOptionEqualToValue={(option, value) => option.value === value.value}
                          onChange={(_, selected) =>
                            setFilters(previous => ({
                              ...previous,
                              [field]: selected.map(option => option.value),
                            }))
                          }
                          renderInput={params => (
                            <TextField {...params} label={filterLabels[field]} variant="outlined" />
                          )}
                          sx={{ minWidth: 0, '& .MuiChip-root': { maxWidth: '100%' } }}
                        />
                      ))}
                    </Box>
                    {hasUnavailableFilters && (
                      <Alert severity="info" sx={{ mt: 1.5 }}>
                        Some selected filters are unavailable in the current reports and remain
                        active. Clear filters to reset them.
                      </Alert>
                    )}
                  </Paper>
                  {emptyState}
                  {filtered.length > 0 && <Overview summary={summary} />}
                </Stack>
              ) : (
                <Stack spacing={1}>
                  {hasFilters && (
                    <Stack
                      component="section"
                      aria-label="Active report filters"
                      direction="row"
                      alignItems="center"
                      justifyContent="space-between"
                      useFlexGap
                      flexWrap="wrap"
                      spacing={1}
                      sx={{ py: 0.5 }}
                    >
                      <Typography
                        variant="body2"
                        color="text.secondary"
                        sx={{ flex: '1 1 320px', minWidth: 0, overflowWrap: 'anywhere' }}
                      >
                        <Box component="span" sx={{ fontWeight: 600 }}>
                          Active filters
                        </Box>
                        {' · '}
                        {activeFilterLabels.join(' · ')}
                      </Typography>
                      <Stack direction="row" spacing={0.5}>
                        <Button size="small" onClick={() => setSavedTab('Overview')}>
                          Edit in Overview
                        </Button>
                        <Button size="small" onClick={clearFilters}>
                          Clear filters
                        </Button>
                      </Stack>
                    </Stack>
                  )}
                  {emptyState}
                  {filtered.length > 0 && tables[index - 1]}
                </Stack>
              ),
          }))}
          ariaLabel="Trivy vulnerability views"
        />
      </ReportListContent>
    </>
  );
}

type CVERow = ReturnType<typeof aggregateCVEs>[number];

function CVEView({ rows, scanCount }: { rows: CVERow[]; scanCount: number }) {
  return (
    <>
      <h5>
        {scanCount} workload scans, {rows.length} CVE issues
      </h5>
      <SectionBox>
        <HeadlampTable
          data={rows}
          columns={[
            {
              header: 'Severity',
              accessorKey: 'severity',
              gridTemplate: '0.2fr',
              Cell: ({ row }) => makeSeverityLabel(row.original.severity),
            },
            {
              header: 'CVE ID',
              accessorKey: 'id',
              gridTemplate: 'auto',
              Cell: ({ row }) => {
                const url = row.original.link;
                return url ? <Link href={url}>{row.original.id}</Link> : row.original.id;
              },
            },
            { id: 'Score', header: 'CVSS', accessorKey: 'score', gridTemplate: 'min-content' },
            {
              header: 'Component',
              accessorKey: 'packages',
              gridTemplate: 'auto',
              Cell: ({ row }) => (
                <span style={{ whiteSpace: 'pre-line' }}>{row.original.packages}</span>
              ),
            },
            {
              header: 'Fix availability',
              accessorKey: 'fixStatus',
              gridTemplate: 'min-content',
              Cell: ({ row }) => {
                const { fixStatus, fixes, total } = row.original;
                return `${fixStatus} (${fixes}/${total})`;
              },
            },
            { header: 'Images', accessorKey: 'images', gridTemplate: 'min-content' },
            { header: 'Workloads', accessorKey: 'workloads', gridTemplate: 'min-content' },
            { header: 'Description', accessorKey: 'title', gridTemplate: 'auto' },
          ]}
          initialState={{ sorting: [{ id: 'Score', desc: true }] }}
        />
      </SectionBox>
    </>
  );
}
