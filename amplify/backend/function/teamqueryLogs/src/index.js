//  © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
//  This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
//  http: // aws.amazon.com/agreement or other written agreement between Customer and either
//  Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.
const { CloudTrailClient, GetQueryResultsCommand } = require("@aws-sdk/client-cloudtrail");
const { DynamoDBClient, GetItemCommand } = require("@aws-sdk/client-dynamodb");
const { callerOf, mayRead, toEvent } = require("./activity");

const REGION = process.env.REGION;
const EventDataStore = (process.env.EVENT_DATA_STORE || "").split("/").pop();
const cloudtrail = new CloudTrailClient({ region: REGION });
const dynamodb = new DynamoDBClient({ region: REGION });
// Small enough that a page of events with long request parameters stays well
// inside the AppSync response limit.
const PAGE_SIZE = 500;

const getItem = async (TableName, id) => {
  const { Item } = await dynamodb.send(
    new GetItemCommand({ TableName, Key: { id: { S: id } }, ConsistentRead: true })
  );
  return Item;
};

/**
 * getLogs(id, nextToken): one page of the activity recorded for a request.
 * The caller names the request, never a CloudTrail query: the query id is read
 * from the session row that teamgetLogs wrote, after checking that the caller
 * is the requester, an approver of the request, or an auditor.
 */
exports.handler = async (event) => {
  const { id, nextToken } = event.arguments || {};
  if (!id) throw new Error("Invalid input");
  const caller = callerOf(event.identity);
  const request = await getItem(process.env.REQUESTS_TABLE_NAME, id);
  if (!mayRead(caller, request)) {
    console.log("Caller", caller.username, "may not read activity for request", id);
    throw new Error("Not authorized");
  }
  const session = await getItem(process.env.SESSIONS_TABLE_NAME, id);
  const queryId = session?.queryId?.S;
  if (!queryId) return { items: [], nextToken: null };
  const page = await cloudtrail.send(
    new GetQueryResultsCommand({
      EventDataStore,
      QueryId: queryId,
      MaxQueryResults: PAGE_SIZE,
      ...(nextToken ? { NextToken: nextToken } : {}),
    })
  );
  console.log("Caller", caller.username, "read", (page.QueryResultRows || []).length, "events for request", id);
  return {
    items: (page.QueryResultRows || []).map(toEvent),
    nextToken: page.NextToken || null,
  };
};
