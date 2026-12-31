// © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
// This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
// http://aws.amazon.com/agreement or other written agreement between Customer and either
// Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.
import React, { useState, useEffect, useRef, useMemo } from "react";
import {
  Alert,
  Box,
  Button,
  ColumnLayout,
  Header,
  Pagination,
  Select,
  StatusIndicator,
  Table,
  TextFilter,
  CollectionPreferences,
  SpaceBetween
} from "@awsui/components-react";
import { useCollection } from "@awsui/collection-hooks";
import { getSessionLogs, fetchLogs, getSession, deleteSessionLogs } from "../Shared/RequestService";
import "../../index.css";
import { CSVLink } from "react-csv";
import { csvSafe } from "../Shared/Csv";
import {
  summarize,
  needsRefresh,
  pastRetention,
  traceCredentials,
  originLabel,
  MAX_HOPS,
  VIEWS,
} from "../Shared/Activity";

// Events are fetched a page (1,000) at a time; stop here and say so rather than
// load an unbounded session into the browser.
const MAX_PAGES = 40;
const MAX_EVENTS = 20000;
const POLL_INTERVAL_MS = 2000;
const POLL_TIMEOUT_MS = 180000;

const access = (item) => (item.readOnly === false ? "Write" : item.readOnly === true ? "Read" : "-");

const COLUMN_DEFINITIONS = [
  {
    id: "eventTime",
    sortingField: "eventTime",
    header: "Time (UTC)",
    cell: (item) => item.eventTime,
    minWidth: 190,
  },
  {
    id: "origin",
    sortingField: "origin",
    header: "Origin",
    cell: (item) => item.origin,
    minWidth: 170,
  },
  {
    id: "eventName",
    sortingField: "eventName",
    header: "Action",
    cell: (item) => item.eventName,
    minWidth: 200,
  },
  {
    id: "eventSource",
    sortingField: "eventSource",
    header: "Service",
    cell: (item) => item.eventSource,
    minWidth: 190,
  },
  {
    id: "awsRegion",
    sortingField: "awsRegion",
    header: "Region",
    cell: (item) => item.awsRegion || "-",
    minWidth: 120,
  },
  {
    id: "access",
    sortingComparator: (a, b) => access(a).localeCompare(access(b)),
    header: "Access",
    cell: (item) => access(item),
    minWidth: 90,
  },
  {
    id: "result",
    sortingField: "errorCode",
    header: "Result",
    cell: (item) =>
      item.errorCode ? (
        <StatusIndicator type="error">{item.errorCode}</StatusIndicator>
      ) : (
        <StatusIndicator type="success">Succeeded</StatusIndicator>
      ),
    minWidth: 170,
  },
  {
    id: "sourceIPAddress",
    sortingField: "sourceIPAddress",
    header: "Source IP",
    cell: (item) => item.sourceIPAddress || "-",
    minWidth: 150,
  },
  {
    id: "roleName",
    sortingField: "roleName",
    header: "Role",
    cell: (item) => item.roleName || "-",
    minWidth: 240,
  },
  {
    id: "recipientAccountId",
    sortingField: "recipientAccountId",
    header: "Account",
    cell: (item) => item.recipientAccountId || "-",
    minWidth: 140,
  },
  {
    id: "accessKeyId",
    sortingField: "accessKeyId",
    header: "Access key",
    cell: (item) => item.accessKeyId || "-",
    minWidth: 210,
  },
  {
    id: "issuedAccessKeyId",
    sortingField: "issuedAccessKeyId",
    header: "Access key issued",
    cell: (item) => item.issuedAccessKeyId || "-",
    minWidth: 210,
  },
  {
    id: "resources",
    header: "Resources",
    cell: (item) => item.resources || "-",
    minWidth: 240,
  },
  {
    id: "requestParameters",
    header: "Request parameters",
    cell: (item) => item.requestParameters || "-",
    minWidth: 300,
  },
  {
    id: "errorMessage",
    header: "Error message",
    cell: (item) => item.errorMessage || "-",
    minWidth: 240,
  },
  {
    id: "userAgent",
    sortingField: "userAgent",
    header: "User agent",
    cell: (item) => item.userAgent || "-",
    minWidth: 200,
  },
  {
    id: "eventType",
    sortingField: "eventType",
    header: "Event type",
    cell: (item) => item.eventType || "-",
    minWidth: 150,
  },
  {
    id: "eventID",
    sortingField: "eventID",
    header: "Event ID",
    cell: (item) => item.eventID,
    minWidth: 180,
  },
  {
    id: "requestID",
    sortingField: "requestID",
    header: "Request ID",
    cell: (item) => item.requestID || "-",
    minWidth: 180,
  },
];

const DEFAULT_COLUMNS = [
  "eventTime",
  "origin",
  "eventName",
  "eventSource",
  "awsRegion",
  "access",
  "result",
  "sourceIPAddress",
  "resources",
];

const VIEW_OPTIONS = [
  { value: "all", label: "All actions" },
  { value: "write", label: "Write actions" },
  { value: "failed", label: "Failed or denied" },
  { value: "roles", label: "Sign-ins and assumed roles" },
];

const MyCollectionPreferences = ({ preferences, setPreferences }) => {
  return (
    <CollectionPreferences
      title="Preferences"
      confirmLabel="Confirm"
      cancelLabel="Cancel"
      preferences={preferences}
      onConfirm={({ detail }) => setPreferences(detail)}
      pageSizePreference={{
        title: "Page size",
        options: [
          { value: 10, label: "10 actions" },
          { value: 30, label: "30 actions" },
          { value: 50, label: "50 actions" },
          { value: 100, label: "100 actions" },
        ],
      }}
      wrapLinesPreference={{
        label: "Wrap lines",
        description: "Check to see all the text and wrap the lines",
      }}
      visibleContentPreference={{
        title: "Select visible columns",
        options: [
          {
            label: "Event properties",
            options: COLUMN_DEFINITIONS.map((c) => ({ id: c.id, label: c.header })),
          },
        ],
      }}
    />
  );
};

function EmptyState({ title, subtitle, action }) {
  return (
    <Box textAlign="center">
      <Box variant="strong">{title}</Box>
      <Box variant="p" padding={{ bottom: "s" }}>
        {subtitle}
      </Box>
      {action}
    </Box>
  );
}

const Stat = ({ label, children }) => (
  <div>
    <Box variant="awsui-key-label">{label}</Box>
    <Box variant="awsui-value-large">{children}</Box>
  </div>
);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function Logs(props) {
  const id = props.item.id;
  const [allItems, setAllItems] = useState([]);
  const [view, setView] = useState(VIEW_OPTIONS[0]);
  const [session, setSession] = useState(null);
  const [error, setError] = useState(null);
  const [truncated, setTruncated] = useState(false);
  const [tableLoading, setTableLoading] = useState(true);
  const csvLink = useRef();
  // Bumped on every load and on unmount so a superseded load stops updating state.
  const loadId = useRef(0);
  const [preferences, setPreferences] = useState({
    pageSize: 30,
    wrapLines: true,
    visibleContent: DEFAULT_COLUMNS,
  });

  // Each event with how its credentials trace back to the request.
  const tracedItems = useMemo(() => {
    const origin = traceCredentials(allItems);
    return allItems.map((event) => ({ ...event, origin: originLabel(origin(event)) }));
  }, [allItems]);
  const viewItems = tracedItems.filter(VIEWS[view.value]);
  const {
    items,
    actions,
    filteredItemsCount,
    collectionProps,
    filterProps,
    paginationProps,
  } = useCollection(viewItems, {
    filtering: {
      empty: (
        <EmptyState
          title="No activity"
          subtitle="No actions were recorded for this session. Events are only available for the retention period of the CloudTrail Lake event data store."
        />
      ),
      noMatch: (
        <EmptyState
          title="No matches"
          subtitle="Your search didn't return any records."
          action={
            <Button onClick={() => actions.setFiltering("")}>
              Clear filter
            </Button>
          }
        />
      ),
    },
    pagination: { pageSize: preferences.pageSize },
    sorting: {},
    selection: {},
  });

  // Access that has not started has no activity to query.
  const notStarted = props.item.status === "scheduled";

  useEffect(() => {
    if (notStarted) setTableLoading(false);
    else load(false);
    return () => {
      loadId.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Ask teamgetLogs to run the query. Someone else may have asked for the same
  // session at the same moment, in which case their row serves both.
  async function requestQuery() {
    try {
      await getSessionLogs(id);
    } catch (err) {
      const exists = (err?.errors || []).some((e) => /ConditionalCheckFailed/.test(e.errorType || ""));
      if (!exists) throw err;
    }
  }

  // Wait for teamgetLogs to run the query and write its status to the row.
  async function waitForQuery(current) {
    const deadline = Date.now() + POLL_TIMEOUT_MS;
    let missing = 0;
    let retried = false;
    while (Date.now() < deadline) {
      if (loadId.current !== current) return null;
      const row = await getSession(id);
      if (row && row.queryStatus) return row;
      missing = row ? 0 : missing + 1;
      if (missing >= 3) {
        // teamgetLogs removes the row when the caller is not the requester, an
        // approver of the request, or an auditor. A row can also vanish when
        // another viewer refreshes, so ask once more before concluding that.
        if (retried) throw new Error("You are not allowed to view the activity of this session.");
        retried = true;
        missing = 0;
        await requestQuery();
      }
      await sleep(POLL_INTERVAL_MS);
    }
    throw new Error("The activity query did not finish in time. Try again in a few minutes.");
  }

  async function load(force) {
    const current = (loadId.current += 1);
    setTableLoading(true);
    setError(null);
    setSession(null);
    setTruncated(false);
    try {
      let row = await getSession(id);
      // The view may have been closed, or refreshed again, while waiting: do
      // not start a query nobody will look at.
      if (loadId.current !== current) return;
      if (row && needsRefresh(row, Date.now(), force)) {
        await deleteSessionLogs(id);
        row = null;
      }
      if (loadId.current !== current) return;
      if (!row) await requestQuery();
      if (!row || !row.queryStatus) row = await waitForQuery(current);
      if (loadId.current !== current) return;
      setSession(row);
      if (row.queryStatus !== "FINISHED") {
        throw new Error(`The activity query ended with status ${row.queryStatus}. Try again in a few minutes.`);
      }
      let events = [];
      let nextToken = null;
      let pages = 0;
      do {
        const page = await fetchLogs({ id, nextToken });
        if (loadId.current !== current) return;
        events = events.concat((page.items || []).filter(Boolean));
        nextToken = page.nextToken;
        pages += 1;
        setAllItems(events);
      } while (nextToken && pages < MAX_PAGES);
      setAllItems(events);
      setTruncated(Boolean(nextToken));
    } catch (err) {
      if (loadId.current !== current) return;
      const message = err?.errors?.[0]?.message || err?.message || "The activity could not be loaded.";
      setAllItems([]);
      setError(message);
    } finally {
      if (loadId.current === current) setTableLoading(false);
    }
  }

  function exportItems() {
    return csvSafe(
      tracedItems.map((item) => {
        const { __typename, ...event } = item;
        return {
          requestId: id,
          requester: props.item.email,
          accountId: props.item.accountId,
          accountName: props.item.accountName,
          role: props.item.role,
          ...event,
        };
      })
    );
  }

  const summary = summarize(allItems);

  return (
    <div className="container">
      <SpaceBetween size="m">
        {error && (
          <Alert type="error" header="Session activity could not be loaded">
            {error}
          </Alert>
        )}
        {!error && session && session.complete !== true && (
          <Alert type="info" header="This session can still gain activity">
            Results are as of {new Date(session.updatedAt).toLocaleString()}. Credentials issued
            during the session stay valid for the permission set's session duration after access
            ends, roles assumed with them for up to {MAX_HOPS} hours more, and CloudTrail delivers
            events with a delay of several minutes. Refresh to run
            the query again.
          </Alert>
        )}
        {notStarted && (
          <Alert type="info" header="This access has not started">
            Activity is available once the elevated access begins.
          </Alert>
        )}
        {!error && !tableLoading && !notStarted && pastRetention(props.item.startTime) && (
          <Alert type="warning" header="Activity may no longer be available">
            This session started more than 7 days ago. The CloudTrail Lake event data store keeps
            events for its retention period (7 days as deployed by TEAM), so events older than
            that are missing here even though they happened.
          </Alert>
        )}
        {truncated && (
          <Alert type="warning" header="Not all activity is shown">
            This session has more events than are loaded here (up to{" "}
            {MAX_EVENTS.toLocaleString()}). The most recent are shown, and the origin of an event may be
            incomplete because the sign-in or AssumeRole call it traces back to is not loaded; query
            the CloudTrail Lake event data store directly for the rest.
          </Alert>
        )}
        {summary.roleAssumptions > 0 && summary.chained > 0 && (
          <Alert type="info" header="Another role was assumed during this session">
            {summary.roleAssumptions} successful AssumeRole call{summary.roleAssumptions === 1 ? "" : "s"}.{" "}
            {summary.chained} action{summary.chained === 1 ? " was" : "s were"} performed with the assumed
            role{summary.roleAssumptions === 1 ? "" : "s"} and {summary.chained === 1 ? "is" : "are"} listed
            with the origin "Assumed role". A role in an account the event data store does not
            record shows no actions here.
          </Alert>
        )}
        {summary.roleAssumptions > 0 && summary.chained === 0 && (
          <Alert type="warning" header="Another role was assumed during this session">
            {summary.roleAssumptions} successful AssumeRole call{summary.roleAssumptions === 1 ? "" : "s"}, but
            no actions under the assumed role{summary.roleAssumptions === 1 ? "" : "s"} were found. Either
            nothing was done with {summary.roleAssumptions === 1 ? "it" : "them"}, or the role is in an
            account the event data store does not record. The role is in the request parameters of
            the AssumeRole event.
          </Alert>
        )}
        {summary.unfollowed > 0 && (
          <Alert type="warning" header="A chain of assumed roles is not followed to its end">
            Roles are followed {MAX_HOPS} deep. {summary.unfollowed} further AssumeRole call
            {summary.unfollowed === 1 ? "" : "s"} went beyond that; actions under{" "}
            {summary.unfollowed === 1 ? "that role" : "those roles"} are not listed here. The access key
            issued is shown on the AssumeRole event and can be followed up in CloudTrail.
          </Alert>
        )}
        <ColumnLayout columns={4} variant="text-grid">
          <Stat label="Actions (sign-ins / under assumed roles)">
            {summary.total} ({summary.signIns} / {summary.chained})
          </Stat>
          <Stat label="Write actions">{summary.writes}</Stat>
          <Stat label="Failed (of which denied)">
            {summary.failed} ({summary.denied})
          </Stat>
          <Stat label="Services / Regions / Source IPs">
            {summary.services} / {summary.regions} / {summary.sourceIps}
          </Stat>
        </ColumnLayout>
        <Table
          {...collectionProps}
          resizableColumns="true"
          wrapLines={preferences.wrapLines}
          loading={tableLoading}
          loadingText="Querying CloudTrail for session activity"
          header={
            <Header
              counter={
                viewItems.length !== allItems.length
                  ? `(${viewItems.length}/${allItems.length})`
                  : `(${allItems.length})`
              }
              description="Management events recorded by CloudTrail for the requester, role and account of this session, newest first"
              actions={
                <SpaceBetween size="s" direction="horizontal">
                  <Button
                    iconName="refresh"
                    ariaLabel="Run the activity query again"
                    onClick={() => load(true)}
                    loading={tableLoading}
                    disabled={notStarted}
                  />
                  <div>
                    <Button
                      disabled={allItems.length === 0 || tableLoading}
                      variant="primary"
                      onClick={() => csvLink.current.link.click()}
                      iconName="download"
                      iconAlign="left"
                    >
                      Download
                    </Button>
                    <CSVLink
                      data={exportItems()}
                      filename={`session_activity_${id}.csv`}
                      className="hidden"
                      ref={csvLink}
                      target="_blank"
                    />
                  </div>
                </SpaceBetween>
              }
            >
              Session activity
            </Header>
          }
          filter={
            <div className="input-container">
              <TextFilter
                {...filterProps}
                filteringPlaceholder="Search activity"
                countText={`${filteredItemsCount} matches`}
                className="input-filter"
              />
              <Select
                className="select-filter"
                selectedOption={view}
                onChange={({ detail }) => setView(detail.selectedOption)}
                options={VIEW_OPTIONS}
                selectedAriaLabel="Selected"
              />
            </div>
          }
          columnDefinitions={COLUMN_DEFINITIONS}
          visibleColumns={preferences.visibleContent}
          pagination={<Pagination {...paginationProps} />}
          preferences={
            <MyCollectionPreferences
              preferences={preferences}
              setPreferences={setPreferences}
            />
          }
          items={items}
        />
      </SpaceBetween>
    </div>
  );
}

export default Logs;
