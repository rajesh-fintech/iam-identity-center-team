//  © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
//  This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
//  http: // aws.amazon.com/agreement or other written agreement between Customer and either
//  Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

/* Amplify Params - DO NOT EDIT
	API_TEAM_GRAPHQLAPIENDPOINTOUTPUT
	API_AWSPIM_GRAPHQLAPIIDOUTPUT
	ENV
	REGION
Amplify Params - DO NOT EDIT */
import crypto from '@aws-crypto/sha256-js';
import { defaultProvider } from '@aws-sdk/credential-provider-node';
import { SignatureV4 } from '@aws-sdk/signature-v4';
import { HttpRequest } from '@aws-sdk/protocol-http';
import { default as fetch, Request } from 'node-fetch';

import {
  CloudTrailClient,
  StartQueryCommand,
  DescribeQueryCommand,
} from "@aws-sdk/client-cloudtrail"
import { sessionCaller, isAuthorized, buildStatement } from "./session.js";

const { Sha256 } = crypto;
const REGION = process.env.REGION;
const EventDataStore = (process.env.EVENT_DATA_STORE).split("/").pop();
const GRAPHQL_ENDPOINT = process.env.API_TEAM_GRAPHQLAPIENDPOINTOUTPUT;

// const {
//   CloudTrailClient,
//   StartQueryCommand,
//   DescribeQueryCommand,
// } = require("@aws-sdk/client-cloudtrail");

const client = new CloudTrailClient({ region: REGION });

const query = /* GraphQL */ `
  mutation UpdateSessions(
    $input: UpdateSessionsInput!
    $condition: ModelSessionsConditionInput
  ) {
    updateSessions(input: $input, condition: $condition) {
      id
      startTime
      endTime
      username
      accountId
      role
      approver_ids
      queryId
      createdAt
      updatedAt
      owner
    }
  }
`;

const getRequestQuery = /* GraphQL */ `
  query GetRequests($id: ID!) {
    getRequests(id: $id) {
      id
      username
      accountId
      role
      startTime
      endTime
      approver_ids
    }
  }
`;

const callAppSync = async (document, variables) => {
  const endpoint = new URL(GRAPHQL_ENDPOINT);

  const signer = new SignatureV4({
    credentials: defaultProvider(),
    region: REGION,
    service: 'appsync',
    sha256: Sha256
  });

  const requestToBeSigned = new HttpRequest({
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      host: endpoint.host
    },
    hostname: endpoint.host,
    body: JSON.stringify({ query: document, variables }),
    path: endpoint.pathname
  });

  const signed = await signer.sign(requestToBeSigned);
  const response = await fetch(new Request(endpoint, signed));
  const body = await response.json();
  if (body.errors) {
    throw new Error(`AppSync returned errors: ${JSON.stringify(body.errors)}`);
  }
  return body.data;
};

const updateItem = async (id, queryId) => {
  const data = await callAppSync(query, { input: { id, queryId } });
  console.log(data);
  return { statusCode: 200, body: JSON.stringify({ data }) };
};

const get_query_status = async (queryId) => {
  const command = new DescribeQueryCommand({ EventDataStore: EventDataStore, QueryId: queryId });
  const response = await client.send(command);
  return response.QueryStatus;
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const processSession = async (image, deadline) => {
  const id = image.id?.S;
  if (!id) return;
  const { getRequests: request } = await callAppSync(getRequestQuery, { id });
  if (!request) {
    console.log("No request for session", id, "- ignoring");
    return;
  }
  if (!isAuthorized(image, request)) {
    console.log("Caller", sessionCaller(image), "may not read logs for request", id, "- ignoring");
    return;
  }
  const started = await client.send(
    new StartQueryCommand({ QueryStatement: buildStatement(EventDataStore, request) })
  );
  const queryId = started.QueryId;
  for (;;) {
    const status = await get_query_status(queryId);
    if (status === "FINISHED") {
      console.log("query Finished - queryId:", queryId);
      return updateItem(id, queryId);
    }
    if (["FAILED", "CANCELLED", "TIMED_OUT"].includes(status)) {
      console.log("query", queryId, "ended with status", status);
      return;
    }
    if (Date.now() + 2000 > deadline) {
      // Stop before the function times out, which would replay the whole batch
      // and start every query again.
      console.log("query", queryId, "still running - giving up on session", id);
      return;
    }
    await sleep(1000);
  }
};

// Longest a single query is waited for.
const MAX_QUERY_WAIT_MS = 120000;

export const handler = async (event, context) => {
  const invocationEnd = Date.now() + (context?.getRemainingTimeInMillis?.() ?? 240000) - 5000;
  for (const record of event["Records"]) {
    const image = record["dynamodb"]["NewImage"];
    try {
      await processSession(image, Math.min(invocationEnd, Date.now() + MAX_QUERY_WAIT_MS));
    } catch (err) {
      // One bad row must not block or replay the rest of the batch.
      console.log("Error processing session", image?.id?.S, err);
    }
  }
};
