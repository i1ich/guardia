#!/usr/bin/env node
import "source-map-support/register";
import * as cdk from "aws-cdk-lib";
import { GuardiaStateStack } from "../lib/state-stack";
import { GuardiaSpikeStack } from "../lib/spike-stack";
import { GuardiaIamStack } from "../lib/iam-stack";
import { GuardiaIntakeStack } from "../lib/intake-stack";
import { GuardiaInjectStack } from "../lib/inject-stack";
import { GuardiaGraphStack, GRAPH_FUNCTION_NAME } from "../lib/graph-stack";

const app = new cdk.App();

const env = {
  account: process.env.CDK_DEFAULT_ACCOUNT,
  region: "sa-east-1",
};

const stateStack = new GuardiaStateStack(app, "GuardiaStateStack", { env });

new GuardiaSpikeStack(app, "GuardiaSpikeStack", {
  env,
  checkpointsTableName: stateStack.checkpointsTable.tableName,
});

new GuardiaIamStack(app, "GuardiaIamStack", {
  env,
  checkpointsTableArn: stateStack.checkpointsTable.tableArn,
  incidentsTableArn: stateStack.incidentsTable.tableArn,
  runbooksBucketArn: stateStack.runbooksBucket.bucketArn,
});

const graphStack = new GuardiaGraphStack(app, "GuardiaGraphStack", {
  env,
  incidentsTableArn: stateStack.incidentsTable.tableArn,
  incidentsTableName: stateStack.incidentsTable.tableName,
  runbooksBucketArn: stateStack.runbooksBucket.bucketArn,
  runbooksBucketName: stateStack.runbooksBucket.bucketName,
});

const intakeStack = new GuardiaIntakeStack(app, "GuardiaIntakeStack", {
  env,
  graphFunctionName: GRAPH_FUNCTION_NAME,
  checkpointsTableArn: stateStack.checkpointsTable.tableArn,
  checkpointsTableName: stateStack.checkpointsTable.tableName,
  incidentsTableArn: stateStack.incidentsTable.tableArn,
  incidentsTableName: stateStack.incidentsTable.tableName,
});

// Intake invokes the graph function by name, so it has to exist first.
intakeStack.addStackDependency(graphStack);

new GuardiaInjectStack(app, "GuardiaInjectStack", {
  env,
  alarmTopicArn: intakeStack.alarmTopic.topicArn,
});
