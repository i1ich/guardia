import * as cdk from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { GuardiaGraphStack } from "../lib/graph-stack";

function synth(): Template {
  const app = new cdk.App();
  const stack = new GuardiaGraphStack(app, "TestGraph", {
    env: { account: "111111111111", region: "sa-east-1" },
    incidentsTableArn: "arn:aws:dynamodb:sa-east-1:111111111111:table/guardia-incidents",
    incidentsTableName: "guardia-incidents",
    runbooksBucketArn: "arn:aws:s3:::guardia-runbooks-test",
    runbooksBucketName: "guardia-runbooks-test",
  });
  return Template.fromStack(stack);
}

function statements(template: Template): any[] {
  return Object.values(template.findResources("AWS::IAM::Policy")).flatMap(
    (p: any) => p.Properties.PolicyDocument.Statement,
  );
}

test("function gets its table, the runbook bucket and no async retries", () => {
  const template = synth();
  template.hasResourceProperties("AWS::Lambda::Function", {
    FunctionName: "guardia-graph",
    Handler: "graph_handler.handler",
    Timeout: 600,
    Environment: {
      Variables: {
        GUARDIA_INCIDENTS_TABLE: "guardia-incidents",
        GUARDIA_RUNBOOKS_BUCKET: "guardia-runbooks-test",
        GUARDIA_GRAPH_STALE_SECONDS: "900",
      },
    },
  });
  template.hasResourceProperties("AWS::Lambda::EventInvokeConfig", { MaximumRetryAttempts: 0 });
});

test("parameter values are readable only for the model parameters", () => {
  const getParameter = statements(synth()).filter((s) => [].concat(s.Action).some((a: string) => /ssm:GetParameter/.test(a)));
  expect(getParameter).toHaveLength(1);
  const resources = JSON.stringify(getParameter[0].Resource);
  expect(getParameter[0].Resource).toHaveLength(4);
  expect(resources).toContain("parameter/guardia/model");
  expect(resources).toContain("parameter/guardia/openrouter-api-key");
  expect(resources).toContain("parameter/guardia/stepfun-api-key");
  expect(resources).not.toContain("*");
});
