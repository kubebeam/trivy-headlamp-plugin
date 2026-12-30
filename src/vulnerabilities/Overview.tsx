import { Box, Button, Paper, Stack, Typography } from '@mui/material';
import type { ReactNode } from 'react';
import { useId, useState } from 'react';
import { Cell, Pie, PieChart } from 'recharts';
import type { SeverityCounts, summarize } from './findings';
import { clusterScope, severities } from './findings';

const colors = {
  Critical: '#a12672',
  High: '#ce3829',
  Medium: '#dc8200',
  Low: '#478a50',
  Unknown: '#77818a',
};
const namespacePreviewRows = 8;
const formatPercent = new Intl.NumberFormat(undefined, {
  style: 'percent',
  maximumFractionDigits: 1,
});

type NamespaceRow = ReturnType<typeof summarize>['byNamespace'][number];

function Metric({ label, value }: { label: string; value: number }) {
  return (
    <Paper
      component="section"
      aria-label={label}
      variant="outlined"
      sx={{ p: { xs: 1.5, sm: 2 }, minWidth: 0 }}
    >
      <Typography component="div" variant="body2" color="text.secondary">
        {label}
      </Typography>
      <Typography component="div" variant="h4" sx={{ fontVariantNumeric: 'tabular-nums' }}>
        {value.toLocaleString()}
      </Typography>
    </Paper>
  );
}

function ChartPanel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Paper
      component="section"
      aria-label={title}
      variant="outlined"
      sx={{ p: { xs: 2, sm: 2.5 }, minWidth: 0, containerType: 'inline-size' }}
    >
      <Typography component="h2" variant="h6" sx={{ mb: 2 }}>
        {title}
      </Typography>
      {children}
    </Paper>
  );
}

function SeverityChart({ label, counts }: { label: string; counts: SeverityCounts }) {
  const data = severities.map(name => ({ name, value: counts[name] })).filter(row => row.value);
  const total = data.reduce((sum, { value }) => sum + value, 0);
  if (!total) return null;
  return (
    <Box>
      <Typography component="h3" variant="subtitle2" color="text.secondary" sx={{ mb: 0.5 }}>
        {label}
      </Typography>
      <Stack direction="row" alignItems="center" spacing={2} useFlexGap flexWrap="wrap">
        <Box aria-hidden="true" sx={{ flex: '0 0 auto' }}>
          <PieChart width={144} height={144} accessibilityLayer={false}>
            <Pie
              data={data}
              dataKey="value"
              nameKey="name"
              innerRadius={41}
              outerRadius={63}
              stroke="none"
              isAnimationActive={false}
            >
              {data.map(({ name }) => (
                <Cell key={name} fill={colors[name]} />
              ))}
            </Pie>
          </PieChart>
        </Box>
        <Box
          component="ul"
          sx={{
            display: 'grid',
            gridTemplateColumns: '1fr max-content max-content',
            columnGap: 1.5,
            rowGap: 0.75,
            listStyle: 'none',
            m: 0,
            p: 0,
            flex: '1 1 168px',
            minWidth: 0,
            maxWidth: 280,
          }}
        >
          {data.map(({ name, value }) => (
            <Box
              component="li"
              key={name}
              sx={{
                display: 'grid',
                gridColumn: '1 / -1',
                gridTemplateColumns: 'subgrid',
                alignItems: 'center',
              }}
            >
              <Stack direction="row" alignItems="center" spacing={1}>
                <Box
                  aria-hidden="true"
                  sx={{
                    width: 9,
                    height: 9,
                    flexShrink: 0,
                    borderRadius: '50%',
                    bgcolor: colors[name],
                  }}
                />
                <Typography variant="body2">{name}</Typography>
              </Stack>
              <Typography
                variant="body2"
                sx={{ fontVariantNumeric: 'tabular-nums', textAlign: 'right' }}
              >
                {value.toLocaleString()}
              </Typography>
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ fontVariantNumeric: 'tabular-nums', textAlign: 'right' }}
              >
                {formatPercent.format(value / total)}
              </Typography>
            </Box>
          ))}
        </Box>
      </Stack>
    </Box>
  );
}

function NamespaceBar({
  row: { namespace, count },
  max,
  separated = false,
}: {
  row: NamespaceRow;
  max: number;
  separated?: boolean;
}) {
  return (
    <Box
      component="li"
      sx={{
        display: 'grid',
        gridTemplateColumns: 'minmax(0, 2fr) minmax(0, 3fr) max-content',
        alignItems: 'center',
        columnGap: 1.5,
        rowGap: 0.5,
        ...(separated && { borderTop: 1, borderColor: 'divider', pt: 1.25 }),
        '@container (max-width: 340px)': { gridTemplateColumns: 'minmax(0, 1fr) max-content' },
      }}
    >
      <Typography variant="body2" sx={{ minWidth: 0, overflowWrap: 'anywhere' }}>
        {namespace}
      </Typography>
      <Box
        aria-hidden="true"
        sx={{
          height: 10,
          borderRadius: 0.5,
          bgcolor: 'action.hover',
          overflow: 'hidden',
          '@container (max-width: 340px)': { gridColumn: '1 / -1', gridRow: 2 },
        }}
      >
        <Box
          sx={{
            width: `${(count / max) * 100}%`,
            height: '100%',
            borderRadius: 0.5,
            bgcolor: namespace === clusterScope ? 'text.secondary' : 'primary.main',
          }}
        />
      </Box>
      <Typography
        variant="body2"
        sx={{
          textAlign: 'right',
          minWidth: '5ch',
          fontWeight: 600,
          fontVariantNumeric: 'tabular-nums',
        }}
      >
        {count.toLocaleString()}
      </Typography>
    </Box>
  );
}

function NamespaceChart({ rows }: { rows: NamespaceRow[] }) {
  const [expanded, setExpanded] = useState(false);
  const listId = useId();
  const namespaced = rows.filter(row => row.namespace !== clusterScope);
  const cluster = rows.find(row => row.namespace === clusterScope);
  const max = Math.max(1, namespaced[0]?.count ?? 0, cluster?.count ?? 0);
  const visible = expanded ? namespaced : namespaced.slice(0, namespacePreviewRows);
  return (
    <Stack spacing={1.5}>
      <Stack component="ul" id={listId} spacing={1.25} sx={{ listStyle: 'none', p: 0, m: 0 }}>
        {visible.map(row => (
          <NamespaceBar key={row.namespace} row={row} max={max} />
        ))}
        {cluster && <NamespaceBar row={cluster} max={max} separated={visible.length > 0} />}
      </Stack>
      {namespaced.length > namespacePreviewRows && (
        <Button
          size="small"
          aria-expanded={expanded}
          aria-controls={listId}
          onClick={() => setExpanded(value => !value)}
          sx={{ alignSelf: 'start' }}
        >
          {expanded ? 'Show fewer namespaces' : `Show all ${namespaced.length} namespaces`}
        </Button>
      )}
    </Stack>
  );
}

export function Overview({ summary }: { summary: ReturnType<typeof summarize> }) {
  return (
    <Stack spacing={2}>
      <Box
        sx={{
          display: 'grid',
          gap: 2,
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 160px), 1fr))',
        }}
      >
        <Metric label="Total findings" value={summary.total} />
        <Metric label="Unique vulnerability IDs" value={summary.unique} />
      </Box>
      {summary.total > 0 && (
        <Box
          sx={{
            display: 'grid',
            gap: 2,
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 360px), 1fr))',
          }}
        >
          <ChartPanel title="Severity breakdown">
            <Stack spacing={2}>
              <SeverityChart label="Namespaced findings" counts={summary.namespaced} />
              <SeverityChart label="Cluster-scoped findings" counts={summary.cluster} />
            </Stack>
          </ChartPanel>
          <ChartPanel title="Namespace breakdown">
            <NamespaceChart rows={summary.byNamespace} />
          </ChartPanel>
        </Box>
      )}
    </Stack>
  );
}
