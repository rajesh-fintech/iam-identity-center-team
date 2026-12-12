# © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
# This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
# http: // aws.amazon.com/agreement or other written agreement between Customer and either
# Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.
import os
import json
import boto3
import requests
from botocore.exceptions import ClientError
from requests_aws_sign import AWSV4Sign
import asyncio
from botocore.config import Config
import auto_approval
    
policy_table_name = os.getenv("POLICY_TABLE_NAME")
settings_table_name = os.getenv("SETTINGS_TABLE_NAME")
approver_table_name = os.getenv("APPROVER_TABLE_NAME")
requests_table_name = os.getenv("REQUESTS_TABLE_NAME")
auto_approval_table_name = os.getenv("AUTO_APPROVAL_TABLE_NAME")
ticket_secret_name = os.getenv("TICKET_SECRET_NAME", "TEAM-ticket-validation")
user_pool_id = os.getenv("AUTH_TEAM06DBB7FC_USERPOOLID")
dynamodb = boto3.resource('dynamodb')
approver_table = dynamodb.Table(approver_table_name)
policy_table = dynamodb.Table(policy_table_name)
settings_table = dynamodb.Table(settings_table_name)
auto_approval_table = dynamodb.Table(auto_approval_table_name) if auto_approval_table_name else None

grant = os.getenv("GRANT_SM")
revoke = os.getenv("REVOKE_SM")
reject = os.getenv("REJECT_SM")
schedule = os.getenv("SCHEDULE_SM")
approval = os.getenv("APPROVAL_SM")
notification_topic_arn = os.getenv("NOTIFICATION_TOPIC_ARN")
sso_login_url = os.getenv("SSO_LOGIN_URL")
fn_teamstatus_arn = os.getenv("FN_TEAMSTATUS_ARN")
fn_teamnotifications_arn = os.getenv("FN_TEAMNOTIFICATIONS_ARN")
team_config = {
    "sso_login_url": sso_login_url,
    "requests_table": requests_table_name,
    "revoke_sm": revoke,
    "grant_sm": grant,
    "fn_teamstatus_arn": fn_teamstatus_arn,
    "fn_teamnotifications_arn": fn_teamnotifications_arn,
}



def list_account_for_ou(ouId):
    account = []
    client = boto3.client('organizations')
    try:
        p = client.get_paginator('list_accounts_for_parent')
        paginator = p.paginate(ParentId=ouId,)

        for page in paginator:
            for acct in page['Accounts']:
                account.extend([{"name": acct['Name'], 'id':acct['Id']}])
        return account
    except ClientError as e:
        print(e.response['Error']['Message'])


def get_entitlements(id):
    response = policy_table.get_item(
        Key={
            'id': id
        }
    )
    return response


def get_settings():
    response = settings_table.get_item(
        Key={
            'id': 'settings'
        }
    )
    return response

def getEntitlements(userId, groupIds):
    eligibility = []
    for id in [userId] + groupIds:
        if not id:
            continue
        entitlement = get_entitlements(id)
        if "Item" not in entitlement.keys():
            continue
        duration = entitlement['Item']['duration']
        policy = {}
        policy['accounts'] = entitlement['Item']['accounts']
        
        for ou in entitlement["Item"]["ous"]:
            data = list_account_for_ou(ou["id"])
            policy['accounts'].extend(data)
            
        policy['permissions'] = entitlement['Item']['permissions']
        policy['approvalRequired'] = entitlement['Item']['approvalRequired']
        policy['duration'] = str(int(duration))
        
        eligibility.append(policy)

    return eligibility

def list_idc_group_membership(userId):
    # Errors are raised, not turned into "no groups": an empty list reads as
    # "not eligible" and would fail a valid request because of a throttled call.
    client = boto3.client('identitystore')
    p = client.get_paginator('list_group_memberships_for_member')
    paginator = p.paginate(IdentityStoreId=sso_instance['IdentityStoreId'],
        MemberId={
            'UserId': userId
        })
    all_idc_groups = []
    for page in paginator:
        all_idc_groups.extend(page["GroupMemberships"])
    return all_idc_groups

def updateRequest(input, condition=None):
    session = boto3.session.Session()
    credentials = session.get_credentials()
    credentials = credentials.get_frozen_credentials()
    region = session.region_name

    input = input
    query = """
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
    """

    endpoint = os.environ.get('API_TEAM_GRAPHQLAPIENDPOINTOUTPUT', None)
    headers = {"Content-Type": "application/json"}
    variables = {'input': input}
    if condition:
        variables['condition'] = condition
    payload = {"query": query, 'variables': variables}

    appsync_region = region
    auth = AWSV4Sign(credentials, appsync_region, 'appsync')

    # A conditional write is expected to lose sometimes (the request changed
    # first); the caller handles None. Any other failed write is raised so the
    # stream retries the record and, after that, sends it to the failure queue,
    # instead of the request silently keeping its old state.
    try:
        response = requests.post(
            endpoint,
            auth=auth,
            json=payload,
            headers=headers,
            timeout=10,
        ).json()
    except Exception as exception:
        print('Error with Query')
        print(exception)
        if condition:
            return None
        raise
    if 'errors' in response:
        print('Error attempting to query AppSync')
        print(response['errors'])
        if condition:
            return None
        raise RuntimeError(f"Request {input.get('id')} was not updated: {response['errors']}")
    print(response)
    return response


def list_existing_sso_instances():
    client = boto3.client('sso-admin')
    try:
        response = client.list_instances()
        return response['Instances'][0]
    except ClientError as e:
        print(e.response['Error']['Message'])


def get_user(username):
    try:
        client = boto3.client('identitystore')
        response = client.get_user_id(
            IdentityStoreId=sso_instance['IdentityStoreId'],
            AlternateIdentifier={
                'UniqueAttribute': {
                    'AttributePath': 'userName',
                    'AttributeValue': username
                },
            }
        )
        if response['UserId']:
            return response['UserId']
        else:
            return
    except ClientError as e:
        print(e.response['Error']['Message'])
        # "No such user" is an answer. Anything else (throttling, a service
        # error) is not: raise so the record is retried, rather than start a
        # workflow with no user id that then cannot grant or revoke.
        if e.response['Error']['Code'] != 'ResourceNotFoundException':
            raise


def invoke_approval_sm(request, sm_arn, notification_config, team_config):
    sfn_client = boto3.client('stepfunctions')
    try:
        response = sfn_client.start_execution(
            stateMachineArn=sm_arn,
            name=request["id"],
            input=(json.dumps({**request, **notification_config, **team_config})))
    except ClientError as e:
        # Executions are named after the request, so a record delivered twice
        # finds its execution already there. Anything else is raised: a
        # workflow that did not start must not look as if it had, least of all
        # a revoke.
        if e.response['Error']['Code'] == 'ExecutionAlreadyExists':
            print(e.response['Error']['Message'])
            return None
        raise
    else:
        sfn_arn = response.get('executionArn')
        return sfn_arn


sso_instance = list_existing_sso_instances()


def get_request_data(data, expire, approval_required):
    request = {
        "email": data.get("email", {}).get("S"),
        "username": data["username"]["S"],
        "duration": str(int(data["duration"]["S"]) * 60 * 60),
        "accountId": data["accountId"]["S"],
        "status": data["status"]["S"],
        "accountName": data["accountName"]["S"],
        "id": data["id"]["S"],
        "role": data["role"]["S"],
        "roleId": data["roleId"]["S"],
        "time": data["duration"]["S"],
        "startTime": data["startTime"]["S"],
        "justification": data["justification"]["S"],
        "ticketNo": data.get("ticketNo", {}).get("S"),
        "approver": data.get("approver", {}).get("S"),
        "approverId": data.get("approverId", {}).get("S"),
        "revoker": data.get("revoker", {}).get("S"),
        "instanceARN": sso_instance['InstanceArn'],
        "approvers": [approver["S"] for approver in data.get("approvers", {}).get("L",[]) if approver["S"] != data.get("email", {}).get("S")],
        "expire": expire,
        "approvalRequired": approval_required
    }
    return request

def eligibility_error(request):
    print("Error - Invalid Eligibility")
    input = {
            'id': request["id"],
            'status': 'error'
            }
    updateRequest(input)
    
def evaluate_eligibility(request, entitlement):
    """Decide a request against the user's eligibility policies.

    Only policies that cover the requested account and permission set count,
    and each is held to its own maximum duration. A policy that allows eight
    hours on a development account says nothing about production, and a
    one-hour policy that needs no approval does not make an eight-hour request
    approval-free. Returns {"approval": bool}, or None if no covering policy
    allows the requested duration.
    """
    allowed = False
    approval_required = True
    for policy in entitlement:
        if not any(request["accountId"] == account["id"] for account in policy["accounts"]):
            continue
        if not any(request["roleId"] == permission["id"] for permission in policy["permissions"]):
            continue
        if int(request["time"]) > int(policy["duration"]):
            continue
        allowed = True
        # One covering policy that needs no approval is enough to skip it.
        if not policy["approvalRequired"]:
            approval_required = False
    if not allowed:
        print("Error - not eligible for this account and permission set for the requested duration")
        return None
    return {"approval": approval_required}


def get_eligibility(request, userId):
    eligible = False
    # Initially assume approval is required
    approvalRequired = True
    groupIds = [group['GroupId'] for group in list_idc_group_membership(userId)]
    entitlement = getEntitlements(userId=userId, groupIds=groupIds)
    print(entitlement)
    decision = evaluate_eligibility(request, entitlement)
    if decision is None:
        return eligibility_error(request)
    return decision          

def check_settings():
    settings = get_settings()
    item_settings = settings.get("Item", {})
    approval_required = item_settings.get("approval", True)
    expiry = int(item_settings.get("expiry", 3)) * 60 * 60
    max_duration = item_settings.get("duration", "9")
    ses_notifications_enabled = item_settings.get("sesNotificationsEnabled", False)
    sns_notifications_enabled = item_settings.get("snsNotificationsEnabled", False)
    slack_notifications_enabled = item_settings.get("slackNotificationsEnabled", False)
    ses_source_email = item_settings.get("sesSourceEmail", "")
    ses_source_arn = item_settings.get("sesSourceArn", "")
    notification_config = {
        "ses_notifications_enabled": ses_notifications_enabled,
        "sns_notifications_enabled": sns_notifications_enabled,
        "slack_notifications_enabled": slack_notifications_enabled,
        "ses_source_email": ses_source_email,
        "ses_source_arn": ses_source_arn,
        "notification_topic_arn": notification_topic_arn,
    }
    return {
        "item": item_settings,
        "approval_required": approval_required, 
        "expiry": expiry, 
        "max_duration": max_duration,
        "notification_config": notification_config,
    }

        
def is_self_actioned(request):
    """True if the request was approved or rejected by its own requester.

    Compared on the Cognito username the API stamps from the caller's token
    (approverId), and on email as a second check.
    """
    approver_id = (request.get("approverId") or "").lower()
    username = (request.get("username") or "").lower()
    if not approver_id or approver_id == username:
        return True
    return (request.get("email") or "").lower() == (request.get("approver") or "").lower()


def invoke_workflow(request, approval_required, notification_config, team_config):
    workflow = None
    self_actioned = request["status"] in ["approved", "rejected"] and is_self_actioned(request)
    if approval_required and request["status"] == "pending":
        print("sending approval")
        workflow = approval
    elif approval_required and request["status"] == "approved" and not self_actioned:
        print("scheduling session")
        workflow = schedule
    elif approval_required and request["status"] == "rejected" and not self_actioned:
        print("rejecting request")
        workflow = reject
    elif request["status"] == "revoked":
        print("revoking session")
        workflow = revoke
    elif request["status"] == "pending" and not approval_required:
        print("scheduling session - approval not required")
        workflow = schedule
    elif request["status"] == "cancelled":
        print("cancelling request")
        workflow = reject
    elif approval_required and self_actioned:
        print("Error: Invalid Approver")
        input = {
                'id': request["id"],
                'status': 'error'
                }
        updateRequest(input)
    else:
        print("no action")
    if workflow:
        invoke_approval_sm(request, workflow, notification_config, team_config)

def get_email(username):
    """Primary email of a TEAM user, read from IAM Identity Center.

    The Cognito email attribute is not used: the app client can write it, so a
    signed-in user could change it. This value decides who may approve a
    request and which Jira user a ticket must be assigned to, so it has to come
    from the identity source. Raises if the user or email cannot be found.
    """
    idc_username = username.split("_", 1)[1] if "_" in username else username
    user_id = get_user(idc_username)
    if not user_id:
        raise ValueError(f"No Identity Center user for {username}")
    client = boto3.client('identitystore')
    response = client.describe_user(
        IdentityStoreId=sso_instance['IdentityStoreId'],
        UserId=user_id
    )
    emails = [e for e in response.get('Emails', []) if e and e.get('Value')]
    primary = [e for e in emails if e.get('Primary')]
    chosen = (primary or emails)
    if not chosen:
        raise ValueError(f"No email in Identity Center for {username}")
    return chosen[0]['Value']

def get_ou(id):
    client = boto3.client('organizations')
    try:
        response = client.list_parents(
            ChildId=id
        )
        return response["Parents"][0]
    except ClientError as e:
        print(e.response['Error']['Message'])

def get_account_name(accountId):
    """Return the authoritative account name from AWS Organizations.

    The accountName supplied by the client is display-only and is not verified
    against accountId, so it must not be trusted.
    """
    client = boto3.client('organizations')
    try:
        response = client.describe_account(AccountId=accountId)
        return response['Account']['Name']
    except ClientError as e:
        print("Unable to derive account name for %s: %s" %
              (accountId, e.response['Error']['Message']))
        return None


async def getPsDetails(ps):
    """Return the authoritative permission set details (Name, SessionDuration).

    The role name supplied by the client is display-only and is not verified
    against roleId, so it must not be trusted.
    """
    client = boto3.client('sso-admin')
    try:
        response = client.describe_permission_set(
            InstanceArn=sso_instance['InstanceArn'],
            PermissionSetArn=ps
        )
        return response['PermissionSet']
    except ClientError as e:
        print("Unable to derive permission set details for %s: %s" %
              (ps, e.response['Error']['Message']))
        return {}

def list_approvers(id):
    try:
        response = approver_table.get_item(
            Key={
                'id': id
            }
        )
        if "Item" in response.keys():
            return (response['Item']['groupIds'])
        else:
            return []
    except ClientError as e:
        print(e.response['Error']['Message'])
        
def get_approver_group_ids(accountId):
    approvers = []
    approvers.extend(list_approvers(accountId))
    ou = get_ou(accountId)
    if ou:
        approvers.extend(list_approvers(ou["Id"]))
    return approvers

def get_approvers(userId):
    client = boto3.client('identitystore')
    response = client.describe_user(
        IdentityStoreId=sso_instance['IdentityStoreId'],
        UserId=userId
    )
    approver_id = "idc_" + response['UserName']
    for email in response['Emails']:
        if email:
            approver = email["Value"]
            break
    return {"approver_id": approver_id, "approver": approver}

def list_group_membership(groupId):
    try:
        client = boto3.client('identitystore')
        p = client.get_paginator('list_group_memberships')
        paginator = p.paginate(IdentityStoreId=sso_instance['IdentityStoreId'],
        GroupId=groupId,
        )
        all_groups = []
        for page in paginator:
            all_groups.extend(page["GroupMemberships"])
        return all_groups
    except ClientError as e:
        print(e.response['Error']['Message'])
        
async def get_approvers_details(accountId):
    approver_groups = get_approver_group_ids(accountId)
    approvers = []
    approver_ids = []
    if approver_groups:
        for group in approver_groups:
            approvers_data = [get_approvers(result["MemberId"]["UserId"])
                for result in list_group_membership(group)]
            for data in approvers_data:
                if data["approver"] not in approvers:
                    approvers.append(data["approver"])
                    approver_ids.append(data["approver_id"].lower())
    return {"approvers":approvers, "approver_ids":approver_ids}

async def updateRequestDetails(request_id, username, accountId, roleId):
    email = get_email(username)
    approver_details = await get_approvers_details(accountId)
    approver_ids = approver_details["approver_ids"]
    approvers = approver_details["approvers"]
    permission_set = await getPsDetails(roleId)
    session_duration = permission_set.get('SessionDuration')

    input = {
        'id': request_id,
        'email': email,
        'approvers': approvers,
        'approver_ids': approver_ids,
        'session_duration': session_duration        
    }

    # accountName and role are client-supplied display values that the API does
    # not verify against accountId/roleId. Overwrite them with the authoritative
    # values so approvers, notifications and the audit trail cannot be spoofed.
    # This runs before the approval workflow is invoked, so approvers only ever
    # see the derived values.
    account_name = get_account_name(accountId)
    if account_name:
        input['accountName'] = account_name

    role_name = permission_set.get('Name')
    if role_name:
        input['role'] = role_name

    updateRequest(input)

def updateApproverDetails(request_id,username):
    approver = get_email(username)
    input = {
            'id': request_id,
            'approver': approver
            }
    updateRequest(input)

def updateRevokerDetails(request_id,username):
    try:
        revoker = get_email(username)
    except ValueError as error:
        # A revoke goes ahead whoever asked for it; record the id the API
        # stamped when the revoker has no email in Identity Center.
        print(f"Revoker email not found, recording the username: {error}")
        revoker = username
    input = {
            'id': request_id,
            'revoker': revoker
            }
    updateRequest(input)

def request_is_updated(status,data,username,request_id):
    updated = False
    if status in ["error", "ended"]:
        return updated
    elif status == "pending" and "email" not in data.keys():
        asyncio.run(updateRequestDetails(request_id, username, data["accountId"]["S"], data["roleId"]["S"]))
        print("updating request details")
    elif status in ["approved","rejected"] and "approver" not in data.keys():
        if "approverId" not in data:
            # Only the API stamps approverId; a row without it was not approved through it.
            print("Error - approved or rejected without an approver")
            updateRequest({'id': request_id, 'status': 'error'})
        else:
            updateApproverDetails(request_id,data["approverId"]["S"])
    elif status == "revoked" and "revoker" not in data.keys():
        if "revokerId" not in data:
            print("Error - revoked without a revoker")
            updateRequest({'id': request_id, 'status': 'error'})
        else:
            updateRevokerDetails(request_id,data["revokerId"]["S"])
    else:
        updated = True
    return updated

def get_auto_approval_policies(group_ids):
    policies = []
    for group_id in group_ids:
        item = auto_approval_table.get_item(Key={"id": group_id}).get("Item")
        if item:
            policies.append(item)
    return policies


def query_appsync(query, variables):
    """Run a GraphQL operation as this function's role. Raises on any error."""
    session = boto3.session.Session()
    credentials = session.get_credentials().get_frozen_credentials()
    endpoint = os.environ.get('API_TEAM_GRAPHQLAPIENDPOINTOUTPUT', None)
    response = requests.post(
        endpoint,
        auth=AWSV4Sign(credentials, session.region_name, 'appsync'),
        json={"query": query, "variables": variables},
        headers={"Content-Type": "application/json"},
        timeout=10,
    ).json()
    if response.get("errors"):
        raise RuntimeError(f"AppSync returned errors: {response['errors']}")
    return response["data"]


# Reads the byApproverAndStatus index, so only auto-approved requests are read.
LIST_AUTO_APPROVED = """
    query AutoApproved($approverId: String!, $filter: ModelrequestsFilterInput, $nextToken: String) {
        requestByApproverAndStatus(approverId: $approverId, filter: $filter, limit: 1000, nextToken: $nextToken) {
            items { id ticketNo }
            nextToken
        }
    }
"""


def count_auto_approvals(ticket_key, pattern, request_id):
    """Number of other requests already auto-approved on this ticket."""
    count = 0
    next_token = None
    while True:
        data = query_appsync(LIST_AUTO_APPROVED, {
            "approverId": auto_approval.APPROVER_ID,
            "filter": {"ticketNo": {"contains": ticket_key}},
            "nextToken": next_token,
        })["requestByApproverAndStatus"]
        for item in data.get("items") or []:
            # "contains" also matches longer keys (ABC-1 in ABC-12); compare the parsed key.
            if item["id"] != request_id and auto_approval.find_ticket_key(pattern, item.get("ticketNo")) == ticket_key:
                count += 1
        next_token = data.get("nextToken")
        if not next_token:
            return count


def ticket_client():
    secret = boto3.client("secretsmanager").get_secret_value(SecretId=ticket_secret_name)
    return auto_approval.JiraClient.from_secret(secret["SecretString"])


def try_auto_approve(request, userId, item_settings):
    """Approve the request without a human if an auto-approval policy and the
    ticket allow it. Returns True only when the approval was written; any
    failure leaves the request to the normal approval workflow."""
    if not item_settings.get("autoApprovalEnabled") or auto_approval_table is None:
        return False
    try:
        group_ids = [g["GroupId"] for g in list_idc_group_membership(userId)]
        policies = get_auto_approval_policies(group_ids)
        if not policies:
            print("Auto-approval: no policy for the requester's groups")
            return False
        client = None

        def check_ticket(key, email):
            nonlocal client
            client = client or ticket_client()
            return client.check(
                key, email,
                required_statuses=auto_approval.required_statuses(item_settings),
                allow_self_reported=bool(item_settings.get("ticketAllowSelfReported")),
            )

        pattern = item_settings.get("ticketKeyPattern") or auto_approval.DEFAULT_TICKET_KEY_PATTERN

        decision = auto_approval.evaluate(
            request, item_settings, policies,
            accounts_for_ou=lambda ou_id: list_account_for_ou(ou_id) or [],
            check_ticket=check_ticket,
            prior_approvals=lambda key: count_auto_approvals(key, pattern, request["id"]),
        )
    except Exception as error:
        print(f"Auto-approval skipped, evaluation failed: {error}")
        return False
    print(f"Auto-approval decision for {request['id']}: {decision}")
    if not decision.auto:
        return False

    result = updateRequest(
        {
            "id": request["id"],
            "status": "approved",
            "approver": auto_approval.APPROVER_NAME,
            "approverId": auto_approval.APPROVER_ID,
            "comment": f"Auto-approved: {decision.reason}"[:1000],
        },
        condition={"status": {"eq": "pending"}},
    )
    if not result or "errors" in result:
        print("Auto-approval not written (request changed or update failed); leaving it to approvers")
        return False

    # The approval stands even if the ticket write-back fails.
    try:
        client.comment(decision.ticket_key, auto_approval.approval_comment(request, decision))
        label = (item_settings.get("ticketApprovalLabel") or "").strip()
        if label:
            client.add_label(decision.ticket_key, label)
    except Exception as error:
        print(f"Auto-approved, but updating {decision.ticket_key} failed: {error}")
    return True


# Statuses a person sets, each of which starts a workflow.
ROUTED_STATUSES = ("pending", "approved", "rejected", "cancelled", "revoked")


def process_record(data):
    print("Checking if request is updated")
    status = data["status"]["S"]
    username = data["username"]["S"]
    request_id = data["id"]["S"]
    try:
        updated = request_is_updated(status,data,username,request_id)
    except ValueError as error:
        # No Identity Center user or email for the requester, approver or revoker.
        # Fail the request visibly instead of retrying and leaving it pending.
        print(f"Error - {error}")
        updateRequest({'id': request_id, 'status': 'error'})
        return
    if updated and status not in ROUTED_STATUSES:
        # Written by the state machines (scheduled, in progress, expired);
        # there is nothing to start and nothing to re-check.
        print("No action for status", status)
    elif updated:
        settings = check_settings()
        approval_required = settings["approval_required"]
        notification_config = settings["notification_config"]
        expiry_time = settings["expiry"]
        request = get_request_data(data, expiry_time, approval_required)
        if request["status"] != "revoked" and int(request["time"]) > int(settings["max_duration"]):
            print("Error: Invalid Duration")
            input = {
                    'id': request["id"],
                    'status': 'error'
                    }
            return updateRequest(input)
        print("Received event: %s" % json.dumps(request))
        userId = get_user((data["username"]["S"])[4:])
        request["userId"] = userId
        if request["status"] == "revoked":
            # Removing access never depends on the requester still being
            # eligible or on the current duration limit. Those are checks on
            # admission; failing them here would mark the request as an error
            # and leave the access in place.
            return invoke_workflow(request, approval_required, notification_config, team_config)
        eligible = get_eligibility(request, userId)
        if eligible:
            if approval_required:
                approval_required = eligible["approval"]
                request["approvalRequired"] = eligible["approval"]
            if approval_required and request["status"] == "pending" and try_auto_approve(request, userId, settings["item"]):
                return
            invoke_workflow(request, approval_required, notification_config, team_config)
    else:
        print("Request not updated")

def handler(event, context):
    for record in event["Records"]:
        data = record["dynamodb"]["NewImage"]
        process_record(data)

