/* 
  Show vulnerability scan results for a workload. 
*/
import { NameValueTable, SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import React from 'react';
import { getURLSegments } from '../common/url';
import { clustervulnerabilityreportClass, vulnerabilityreportClass } from '../model';
import { VulnerabilityReport } from '../types/VulnerabilityReport';
import { getCVESummary } from './CVESummary';
import { getImage } from './util';
import { VulnerabilityResults } from './VulnerabilityResults';

export function VulnerabilityReportDetails() {
  const [name, namespace] = getURLSegments(-1, -2);
  const [vulnerabilityReportObject, setvulnerabilityReportObject] = React.useState(null);

  if (namespace === '-')
    clustervulnerabilityreportClass.useApiGet(setvulnerabilityReportObject, name);
  else vulnerabilityreportClass.useApiGet(setvulnerabilityReportObject, name, namespace);

  if (!vulnerabilityReportObject) {
    return <div></div>;
  }
  const vulnerabilityReport: VulnerabilityReport = vulnerabilityReportObject.jsonData;

  return (
    <>
      <SectionBox title="Workload scan" backLink>
        <NameValueTable
          rows={[
            {
              name: 'Workload',
              value: vulnerabilityReport.metadata.labels['trivy-operator.resource.name'],
            },
            {
              name: 'Container',
              value: vulnerabilityReport.metadata.labels['trivy-operator.container.name'],
            },
            {
              name: 'Kind',
              value: vulnerabilityReport.metadata.labels['trivy-operator.resource.kind'],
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
              value: `${vulnerabilityReport.report.os.family}:${vulnerabilityReport.report.os.name}`,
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
