import {
  Link as HeadlampLink,
  NameValueTable,
  SectionBox,
  Table as HeadlampTable,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { KubeObject } from '@kinvolk/headlamp-plugin/lib/lib/k8s/cluster';
import { Alert, FormControlLabel, Switch } from '@mui/material';
import { useState } from 'react';
import { getURLSegments } from '../common/url';
import { TrivySettings, useLocalStorage } from '../common/webStorage';
import { RoutingPath } from '../index';
import { clustercompliancereportClass } from '../model';
import { ClusterComplianceReport } from '../types/ClusterComplianceReport';
import { ClusterComplianceReportSpecComplianceControls } from '../types/ClusterComplianceReportSpecComplianceControls';
import { getControlFailures } from './controlFailures';

export function ClusterComplianceDetails() {
  const [name] = getURLSegments(-1);

  const [clusterComplianceReportObject, setClusterComplianceReportObject] =
    useState<KubeObject>(null);

  clustercompliancereportClass.useApiGet(setClusterComplianceReportObject, name);

  if (!clusterComplianceReportObject) {
    return <div></div>;
  }

  const clusterComplianceReport: ClusterComplianceReport = clusterComplianceReportObject.jsonData;

  return (
    <>
      <SectionBox title={name} backLink>
        <NameValueTable
          rows={[
            {
              name: 'Name',
              value: clusterComplianceReport.metadata.name,
            },
            {
              name: 'Description',
              value: clusterComplianceReport.spec?.compliance.description,
            },
            {
              name: 'Version',
              value: clusterComplianceReport.spec?.compliance.version,
            },
            {
              name: 'Platform',
              value: clusterComplianceReport.spec?.compliance.platform,
            },
            {
              name: 'Related Resources',
              value: clusterComplianceReport.spec?.compliance.relatedResources.join(', '),
            },
          ]}
        />
      </SectionBox>
      <Results clusterComplianceReport={clusterComplianceReport} />
    </>
  );
}

function Results(props: Readonly<{ clusterComplianceReport: ClusterComplianceReport }>) {
  const { clusterComplianceReport } = props;
  const [isFailedControlSwitchChecked, setIsFailedControlSwitchChecked] = useLocalStorage(
    TrivySettings.FailedControls,
    true
  );
  const failures = getControlFailures(clusterComplianceReport.status);
  const allControls = clusterComplianceReport.spec?.compliance.controls;
  const controls =
    isFailedControlSwitchChecked && failures
      ? allControls?.filter(control => failures.get(control.id) > 0)
      : allControls;

  return (
    <>
      {!failures && (
        <Alert severity="info">Trivy has not calculated the results of this report yet.</Alert>
      )}
      <FormControlLabel
        checked={isFailedControlSwitchChecked}
        control={<Switch color="primary" />}
        label={'Failed controls'}
        onChange={(event: any, checked: boolean) => {
          setIsFailedControlSwitchChecked(checked);
        }}
      />
      <SectionBox title="Results">
        <HeadlampTable
          data={controls}
          columns={[
            {
              header: 'ID',
              accessorKey: 'id',
              gridTemplate: 'min-content',
            },
            {
              header: 'Name',
              accessorKey: 'name',
              gridTemplate: 'auto',
            },
            {
              header: 'Checks',
              accessorFn: (control: ClusterComplianceReportSpecComplianceControls) => {
                const controlDef = clusterComplianceReport.spec?.compliance.controls.find(
                  element => element.id === control.id
                );
                return controlDef?.checks?.map(check => check.id);
              },
              Cell: ({ cell }: any) => {
                const checks: string[] = cell.getValue();
                if (checks) {
                  return checks.map(check => (
                    <HeadlampLink
                      routeName={RoutingPath.ControlResults}
                      params={{ control: check }}
                    >
                      {check}
                    </HeadlampLink>
                  ));
                }
              },
              gridTemplate: 'auto',
            },
            {
              header: 'Description',
              accessorKey: 'description',
              gridTemplate: 'auto',
            },
            {
              header: 'Severity',
              accessorKey: 'severity',
              //Cell: ({ cell }: any) => makeSeverityLabel(cell.getValue()),
              gridTemplate: 'min-content',
            },
            {
              header: 'Failures',
              accessorFn: (control: ClusterComplianceReportSpecComplianceControls) =>
                failures?.get(control.id) ?? '-',
            },
          ]}
        />
      </SectionBox>
    </>
  );
}
