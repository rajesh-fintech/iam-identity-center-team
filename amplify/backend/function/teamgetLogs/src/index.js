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
  CancelQueryCommand,
} from "@aws-sdk/client-cloudtrail"
import { sessionCaller, isAuthorized, buildStatement, queryWindow } from "./session.js";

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

const updateSessionMutation = /* GraphQL */ `
  mutation UpdateSessions($input: UpdateSessionsInput!) {
    updateSessions(input: $input) {
      id
      queryId
      queryStatus
    }
  }
`;

const deleteSessionMutation = /* GraphQL */ `
  mutation DeleteSessions($input: DeleteSessionsInput!, $condition: ModelSessionsConditionInput) {
    deleteSessions(input: $input, condition: $condition) {
      id
    }
  }
`;

const getRequestQuery = /* GraphQL */ `
  query GetRequests($id: ID!) {
    getRequests(id: $id) {
      id
      username
      email
      accountId
      role
      startTime
      endTime
      session_duration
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

const get_query_status = async (queryId) => {
  const command = new DescribeQueryCommand({ EventDataStore: EventDataStore, QueryId: queryId });
  const response = await client.send(command);
  return response.QueryStatus;
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The row is rewritten from the stored request, so who may read it (username,
// approver_ids) and what it describes never depend on what the browser sent.
const recordResult = (request, window, result) =>
  callAppSync(updateSessionMutation, {
    input: {
      id: request.id,
      username: request.username,
      approver_ids: request.approver_ids,
      accountId: request.accountId,
      role: request.role,
      // No window when the request's times could not be read.
      ...(window
        ? { startTime: window.start.toISOString(), endTime: window.end.toISOString(), complete: window.complete }
        : {}),
      ...result,
    },
  });

const cancelQuery = async (queryId) => {
  try {
    await client.send(new CancelQueryCommand({ EventDataStore: EventDataStore, QueryId: queryId }));
  } catch (err) {
    console.log("query", queryId, "could not be cancelled", err);
  }
};

const runQuery = async (statement, deadline) => {
  // Do not start (and pay for) a query there is no time left to wait for.
  if (Date.now() + 2000 > deadline) return { queryStatus: "TIMED_OUT" };
  const started = await client.send(new StartQueryCommand({ QueryStatement: statement }));
  const queryId = started.QueryId;
  try {
    for (;;) {
      const status = await get_query_status(queryId);
      if (status === "FINISHED") return { queryId, queryStatus: status };
      if (["FAILED", "CANCELLED", "TIMED_OUT"].includes(status)) {
        console.log("query", queryId, "ended with status", status);
        return { queryStatus: status };
      }
      if (Date.now() + 2000 > deadline) {
        // Stop before the function times out, which would replay the whole
        // batch and start every query again. The next view starts a fresh
        // query, so do not leave this one running.
        console.log("query", queryId, "still running - cancelling");
        await cancelQuery(queryId);
        return { queryStatus: "TIMED_OUT" };
      }
      await sleep(1000);
    }
  } catch (err) {
    await cancelQuery(queryId);
    throw err;
  }
};

const processSession = async (image, deadline) => {
  const id = image.id?.S;
  if (!id) return;
  const { getRequests: request } = await callAppSync(getRequestQuery, { id });
  if (!request || !isAuthorized(image, request)) {
    // Remove the row so it cannot sit on the id and block the people who are
    // allowed to read this session. The row may already have been replaced by
    // one of theirs, so only the row this event is about is removed: expireAt
    // is set by the resolver from the time the row was created.
    console.log("Caller", sessionCaller(image), "may not read activity for request", id, "- removing row");
    const expireAt = Number(image.expireAt?.N);
    try {
      await callAppSync(deleteSessionMutation, {
        input: { id },
        condition: { expireAt: Number.isFinite(expireAt) ? { eq: expireAt } : { attributeExists: false } },
      });
    } catch (err) {
      console.log("Row for request", id, "was already removed or replaced");
    }
    return;
  }
  const now = new Date();
  let window;
  let result;
  try {
    window = queryWindow(request, now);
    result = await runQuery(buildStatement(EventDataStore, request, now), deadline);
  } catch (err) {
    console.log("Error querying activity for request", id, err);
    result = { queryStatus: "FAILED" };
  }
  await recordResult(request, window, result);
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
