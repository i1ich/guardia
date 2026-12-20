import * as path from "path";
import * as cdk from "aws-cdk-lib";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as logs from "aws-cdk-lib/aws-logs";
import { Construct } from "constructs";
import { assertNoForbiddenActions } from "./iam-policy-guard";
import { CHECKPOINT_STATE_ACTIONS, READ_INSPECTION_ACTIONS, RUNBOOK_READ_ACTIONS } from "./iam-stack";

export const GRAPH_FUNCTION_NAME = "guardia-graph";
const GRAPH_TIMEOUT = cdk.Duration.minutes(10);
/** A claim older than the timeout plus this margin belongs to a run that no longer exists. */
const STALE_MARGIN_SECONDS = 300;

/** The only parameters whose values the graph Lambda may read (see PROVIDERS in model.py). */
export const MODEL_PARAMETERS = [
  "guardia/model",
  "guardia/model-provider",
  "guardia/openrouter-api-key",
  "guardia/stepfun-api-key",
];

export interface GuardiaGraphStackProps extends cdk.StackProps {
  incidentsTableArn: string;
  incidentsTableName: string;
  runbooksBucketArn: string;
  runbooksBucketName: string;
}

/**
 * The Lambda that runs the triage graph for one incident, started by intake.
 *
 * It has its own role rather than guardia-read-role: it needs to write logs
 * and to read the model key, neither of which that role may do. Run
 * lambda/t10-graph/build.sh before synth/deploy.
 */
export class GuardiaGraphStack extends cdk.Stack {
  public readonly graphFunction: lambda.Function;

  constructor(scope: Construct, id: string, props: GuardiaGraphStackProps) {
    super(scope, id, props);

    this.graphFunction = new lambda.Function(this, "GraphFunction", {
      functionName: GRAPH_FUNCTION_NAME,
      code: lambda.Code.fromAsset(path.join(__dirname, "..", "lambda", "t10-graph", "build")),
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: "graph_handler.handler",
      // A measured run takes about 100-120 s (three rounds).
      timeout: GRAPH_TIMEOUT,
      memorySize: 1024,
      // The handler claims the incident row before running, so an async retry
      // would only be skipped.
      retryAttempts: 0,
      logGroup: new logs.LogGroup(this, "GraphLogs", {
        logGroupName: `/aws/lambda/${GRAPH_FUNCTION_NAME}`,
        retention: logs.RetentionDays.ONE_MONTH,
      }),
      environment: {
        GUARDIA_INCIDENTS_TABLE: props.incidentsTableName,
        GUARDIA_RUNBOOKS_BUCKET: props.runbooksBucketName,
        GUARDIA_GRAPH_STALE_SECONDS: String(GRAPH_TIMEOUT.toSeconds() + STALE_MARGIN_SECONDS),
      },
    });

    assertNoForbiddenActions(
      [...READ_INSPECTION_ACTIONS, ...CHECKPOINT_STATE_ACTIONS, ...RUNBOOK_READ_ACTIONS, "ssm:GetParameter"],
      GRAPH_FUNCTION_NAME,
    );
    this.graphFunction.addToRolePolicy(
      new iam.PolicyStatement({
        sid: "GuardiaReadOnlyInspection",
        actions: READ_INSPECTION_ACTIONS,
        resources: ["*"],
      }),
    );
    this.graphFunction.addToRolePolicy(
      new iam.PolicyStatement({
        sid: "GuardiaIncidentRows",
        actions: CHECKPOINT_STATE_ACTIONS,
        resources: [props.incidentsTableArn],
      }),
    );
    this.graphFunction.addToRolePolicy(
      new iam.PolicyStatement({
        sid: "GuardiaRunbookRead",
        actions: RUNBOOK_READ_ACTIONS,
        resources: [props.runbooksBucketArn, `${props.runbooksBucketArn}/*`],
      }),
    );
    this.graphFunction.addToRolePolicy(
      new iam.PolicyStatement({
        sid: "GuardiaModelConfig",
        actions: ["ssm:GetParameter"],
        resources: MODEL_PARAMETERS.map((name) =>
          this.formatArn({ service: "ssm", resource: "parameter", resourceName: name }),
        ),
      }),
    );
  }
}
