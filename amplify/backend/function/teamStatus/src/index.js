/* Amplify Params - DO NOT EDIT
	API_TEAM_GRAPHQLAPIENDPOINTOUTPUT
	API_TEAM_GRAPHQLAPIIDOUTPUT
	ENV
	REGION
Amplify Params - DO NOT EDIT */

import crypto from '@aws-crypto/sha256-js';
import { defaultProvider } from '@aws-sdk/credential-provider-node';
import { SignatureV4 } from '@aws-sdk/signature-v4';
import { HttpRequest } from '@aws-sdk/protocol-http';
import { default as fetch, Request } from 'node-fetch';
import { nextStatus } from './status.js';

const { Sha256 } = crypto;
const REGION = process.env.REGION;
const GRAPHQL_ENDPOINT = process.env.API_TEAM_GRAPHQLAPIENDPOINTOUTPUT;

const query = /* GraphQL */ `
        mutation UpdateRequests(
            $input: UpdateRequestsInput!
            $condition: ModelRequestsConditionInput
        ) {
            updateRequests(input: $input, condition: $condition) {
            id
            email
            accountId
            accountName
            role
            roleId
            startTime
            duration
            justification
            status
            comment
            username
            approver
            approverId
            approvers
            approver_ids
            revoker
            revokerId
            endTime
            ticketNo
            revokeComment
            createdAt
            updatedAt
            owner
            }
        }
`;

/**
 * @type {import('@types/aws-lambda').APIGatewayProxyHandler}
 */

const updateItem = async (id, status) => {
    const variables = {
      input: {
        id: id,
        status: status
      } 
    }
  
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
      body: JSON.stringify({ query, variables }),
      path: endpoint.pathname
    });
  
    const signed = await signer.sign(requestToBeSigned);
    const request = new Request(endpoint, signed);
  
    // Throw when the status was not written, so the state machine task fails
    // and its Retry and Catch apply. Returning a 400 here used to count as
    // success, leaving the request in its old status.
    const response = await fetch(request);
    const body = await response.json();
    console.log(body);
    if (!response.ok || body.errors) {
      throw new Error(`Status of request ${id} was not updated: ${JSON.stringify(body.errors || body)}`);
    }
    return {
      statusCode: 200,
      body: JSON.stringify(body)
    };
  };

export const handler = async (event) => {
    console.log(`EVENT: ${JSON.stringify(event)}`);
    const id = event.id;
    const response = await updateItem (id, nextStatus(event));
    return response;
};
