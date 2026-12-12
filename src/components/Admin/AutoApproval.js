// Auto-approval policies: which Identity Center groups may have requests
// approved without a human, for which accounts/OUs and permission sets, and
// within which duration and start-time limits. The router also requires a
// valid Jira ticket assigned to the requester (see the auto-approval docs).
import React, { useState, useEffect } from "react";
import {
  Box,
  Button,
  ButtonDropdown,
  CollectionPreferences,
  ColumnLayout,
  Form,
  FormField,
  Header,
  Input,
  Modal,
  Multiselect,
  Pagination,
  Select,
  SpaceBetween,
  Spinner,
  StatusIndicator,
  Table,
  TextContent,
  TextFilter,
  Toggle,
} from "@awsui/components-react";
import { useCollection } from "@awsui/collection-hooks";
import { API, graphqlOperation } from "aws-amplify";
import Ous from "../Shared/Ous";
import { onPublishOUs, onPublishPermissions } from "../../graphql/subscriptions";
import {
  fetchAccounts,
  fetchOUs,
  fetchIdCGroups,
  fetchPermissions,
  getAllAutoApprovalPolicies,
  addAutoApprovalPolicy,
  editAutoApprovalPolicy,
  delAutoApprovalPolicy,
} from "../Shared/RequestService";
import "../../index.css";

const MAX_HOURS = 8000;

const list = (items) =>
  items && items.length > 0 ? (
    <TextContent>
      <ul>
        {items.map(({ id, name }) => (
          <li key={id}>{name}</li>
        ))}
      </ul>
    </TextContent>
  ) : (
    "-"
  );

const COLUMN_DEFINITIONS = [
  { id: "name", sortingField: "name", header: "Group", cell: (i) => i.name, width: 200 },
  {
    id: "enabled",
    sortingField: "enabled",
    header: "Status",
    cell: (i) => (
      <StatusIndicator type={i.enabled ? "success" : "stopped"}>
        {i.enabled ? "Enabled" : "Disabled"}
      </StatusIndicator>
    ),
    width: 120,
  },
  { id: "accounts", header: "Accounts", cell: (i) => list(i.accounts), width: 200 },
  { id: "ous", header: "OUs", cell: (i) => list(i.ous), width: 200 },
  { id: "permissions", header: "Permissions", cell: (i) => list(i.permissions), width: 200 },
  {
    id: "maxDuration",
    sortingField: "maxDuration",
    header: "Max duration",
    cell: (i) => `${i.maxDuration} hours`,
    width: 120,
  },
  {
    id: "maxStartAhead",
    sortingField: "maxStartAhead",
    header: "Max start ahead",
    cell: (i) => `${i.maxStartAhead} hours`,
    width: 130,
  },
  { id: "ticketNo", sortingField: "ticketNo", header: "TicketNo", cell: (i) => i.ticketNo || "-", width: 130 },
  { id: "modifiedBy", sortingField: "modifiedBy", header: "Modified by", cell: (i) => i.modifiedBy || "-", width: 180 },
];

const SEARCHABLE_COLUMNS = ["name", "ticketNo", "modifiedBy"];

const toOptions = (items) =>
  (items || []).map(({ id, name }) => ({ label: name, value: id, description: id }));
const fromOptions = (options) => options.map(({ value, label }) => ({ name: label, id: value }));

const EMPTY_FORM = {
  group: null,
  accounts: [],
  ous: [],
  permissions: [],
  maxDuration: "1",
  maxStartAhead: "1",
  enabled: true,
  ticketNo: "",
};

function isHours(value) {
  const n = Number(value);
  return value !== "" && !isNaN(n) && n > 0 && n <= MAX_HOURS;
}

function AutoApproval(props) {
  const [allItems, setAllItems] = useState([]);
  const [tableLoading, setTableLoading] = useState(true);
  const [preferences, setPreferences] = useState({
    pageSize: 10,
    visibleContent: COLUMN_DEFINITIONS.map((c) => c.id),
  });

  const [mode, setMode] = useState(null); // null | "add" | "edit"
  const [form, setForm] = useState(EMPTY_FORM);
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const [deleteVisible, setDeleteVisible] = useState(false);

  const [accounts, setAccounts] = useState([]);
  const [accountStatus, setAccountStatus] = useState("finished");
  const [groups, setGroups] = useState([]);
  const [groupStatus, setGroupStatus] = useState("finished");
  const [ous, setOUs] = useState([]);
  const [permissions, setPermissions] = useState([]);
  const [permissionStatus, setPermissionStatus] = useState("finished");

  const { items, actions, filteredItemsCount, collectionProps, filterProps, paginationProps } =
    useCollection(allItems, {
      filtering: {
        filteringFunction: (item, text) =>
          SEARCHABLE_COLUMNS.some(
            (key) => typeof item[key] === "string" && item[key].toLowerCase().includes(text.toLowerCase())
          ),
        empty: (
          <Box textAlign="center">
            <Box variant="strong">No auto-approval policies</Box>
            <Box variant="p" padding={{ bottom: "s" }}>
              Every request that needs approval goes to the approvers.
            </Box>
            <Button onClick={openAdd}>Add auto-approval policy</Button>
          </Box>
        ),
        noMatch: (
          <Box textAlign="center">
            <Box variant="strong">No matches</Box>
            <Button onClick={() => actions.setFiltering("")}>Clear filter</Button>
          </Box>
        ),
      },
      pagination: { pageSize: preferences.pageSize },
      sorting: {},
      selection: {},
    });
  const { selectedItems } = collectionProps;

  useEffect(() => {
    props.addNotification([]);
    refresh();
    loadGroups();
    loadAccounts();
    loadOUs();
    loadPermissions();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function notify(type, content) {
    props.addNotification([
      { type, content, dismissible: true, onDismiss: () => props.addNotification([]) },
    ]);
  }

  function refresh() {
    setTableLoading(true);
    getAllAutoApprovalPolicies()
      .then((data) => setAllItems(data))
      .catch(() => notify("error", "Could not load auto-approval policies"))
      .finally(() => setTableLoading(false));
  }

  function loadGroups() {
    setGroupStatus("loading");
    fetchIdCGroups().then((data) => {
      setGroups(data || []);
      setGroupStatus("finished");
    });
  }

  function loadAccounts() {
    setAccountStatus("loading");
    fetchAccounts().then((data) => {
      setAccounts(data || []);
      setAccountStatus("finished");
    });
  }

  function loadOUs() {
    fetchOUs().then(() => {
      const subscription = API.graphql(graphqlOperation(onPublishOUs)).subscribe({
        next: (result) => {
          setOUs(JSON.parse(result.value.data.onPublishOUs.ous));
          subscription.unsubscribe();
        },
      });
    });
  }

  function loadPermissions() {
    setPermissionStatus("loading");
    fetchPermissions().then((data) => {
      const subscription = API.graphql(graphqlOperation(onPublishPermissions)).subscribe({
        next: (result) => {
          if (result.value.data.onPublishPermissions.id === data.id) {
            setPermissions(result.value.data.onPublishPermissions.permissions);
            setPermissionStatus("finished");
            subscription.unsubscribe();
          }
        },
      });
    });
  }

  function set(field, value) {
    setForm((f) => ({ ...f, [field]: value }));
    setErrors((e) => ({ ...e, [field]: undefined }));
  }

  function openAdd() {
    setForm(EMPTY_FORM);
    setErrors({});
    setMode("add");
  }

  function openEdit() {
    const p = selectedItems[0];
    setForm({
      group: { label: p.name, value: p.id },
      accounts: toOptions(p.accounts),
      ous: toOptions(p.ous),
      permissions: toOptions(p.permissions),
      maxDuration: p.maxDuration || "1",
      maxStartAhead: p.maxStartAhead || "1",
      enabled: !!p.enabled,
      ticketNo: p.ticketNo || "",
    });
    setErrors({});
    setMode("edit");
  }

  function validate() {
    const e = {};
    if (!form.group) e.group = "Select an Identity Center group";
    if (form.permissions.length < 1) e.permissions = "Select at least one permission set";
    if (form.accounts.length < 1 && form.ous.length < 1) {
      e.accounts = "Select accounts and/or OUs";
      e.ous = "Select accounts and/or OUs";
    }
    if (!isHours(form.maxDuration)) e.maxDuration = `Enter a number of hours between 1 and ${MAX_HOURS}`;
    if (!isHours(form.maxStartAhead)) e.maxStartAhead = `Enter a number of hours between 1 and ${MAX_HOURS}`;
    setErrors(e);
    return Object.keys(e).length === 0;
  }

  async function save() {
    if (!validate()) return;
    setSaving(true);
    const data = {
      id: form.group.value,
      name: form.group.label,
      type: "Group",
      accounts: fromOptions(form.accounts),
      ous: fromOptions(form.ous),
      permissions: fromOptions(form.permissions),
      maxDuration: String(form.maxDuration),
      maxStartAhead: String(form.maxStartAhead),
      enabled: form.enabled,
      ticketNo: form.ticketNo,
      modifiedBy: props.user,
    };
    try {
      if (mode === "add") await addAutoApprovalPolicy(data);
      else await editAutoApprovalPolicy(data);
      notify("success", `Auto-approval policy ${mode === "add" ? "added" : "updated"}`);
      setMode(null);
      refresh();
    } catch (err) {
      notify("error", "Could not save the auto-approval policy");
    } finally {
      setSaving(false);
    }
  }

  async function remove() {
    setSaving(true);
    try {
      await Promise.all(selectedItems.map((item) => delAutoApprovalPolicy({ id: item.id })));
      notify("success", "Auto-approval policy deleted");
      refresh();
    } catch (err) {
      notify("error", "Could not delete the auto-approval policy");
    } finally {
      setSaving(false);
      setDeleteVisible(false);
    }
  }

  const existingIds = allItems.map(({ id }) => id);

  const formFields = (
    <SpaceBetween direction="vertical" size="l">
      {mode === "add" ? (
        <FormField
          label="Identity Center group"
          stretch
          description="Members of this group can be auto-approved. One policy per group."
          errorText={errors.group}
        >
          <Select
            statusType={groupStatus}
            loadingText="Loading groups"
            filteringType="auto"
            placeholder="Select a group"
            options={groups.map((g) => ({
              label: g.DisplayName,
              value: g.GroupId,
              description: g.GroupId,
              disabled: existingIds.includes(g.GroupId),
            }))}
            selectedOption={form.group}
            onChange={({ detail }) => set("group", detail.selectedOption)}
          />
        </FormField>
      ) : (
        <ColumnLayout columns={2} variant="text-grid">
          <div>
            <Box variant="awsui-key-label">Group</Box>
            <div>{form.group && form.group.label}</div>
          </div>
          <div>
            <Box variant="awsui-key-label">Id</Box>
            <div>{form.group && form.group.value}</div>
          </div>
        </ColumnLayout>
      )}
      <FormField label="Accounts" stretch description="Accounts that can be auto-approved" errorText={errors.accounts}>
        <Multiselect
          statusType={accountStatus}
          loadingText="Loading accounts"
          filteringType="auto"
          placeholder="Select accounts"
          options={accounts.map((a) => ({ label: a.name, value: a.id, description: a.id }))}
          selectedOptions={form.accounts}
          onChange={({ detail }) => {
            set("accounts", detail.selectedOptions);
            setErrors((e) => ({ ...e, ous: undefined }));
          }}
          deselectAriaLabel={(e) => `Remove ${e.label}`}
        />
      </FormField>
      <FormField label="OUs" stretch description="Every account in these OUs can be auto-approved" errorText={errors.ous}>
        {ous.length === 1 ? (
          <Ous
            options={ous}
            resource={form.ous}
            setResource={(value) => {
              set("ous", value);
              setErrors((e) => ({ ...e, accounts: undefined }));
            }}
          />
        ) : (
          <Spinner size="large" />
        )}
      </FormField>
      <FormField label="Permission sets" stretch description="Permission sets that can be auto-approved" errorText={errors.permissions}>
        <Multiselect
          statusType={permissionStatus}
          loadingText="Loading permission sets"
          filteringType="auto"
          placeholder="Select permission sets"
          options={permissions.map((p) => ({ label: p.Name, value: p.Arn, description: p.Arn }))}
          selectedOptions={form.permissions}
          onChange={({ detail }) => set("permissions", detail.selectedOptions)}
          deselectAriaLabel={(e) => `Remove ${e.label}`}
        />
      </FormField>
      <ColumnLayout columns={2}>
        <FormField
          label="Max duration"
          description="Longer requests go to the approvers (hours)"
          errorText={errors.maxDuration}
        >
          <Input type="number" value={form.maxDuration} onChange={({ detail }) => set("maxDuration", detail.value)} />
        </FormField>
        <FormField
          label="Max start ahead"
          description="Requests starting later than this go to the approvers (hours)"
          errorText={errors.maxStartAhead}
        >
          <Input type="number" value={form.maxStartAhead} onChange={({ detail }) => set("maxStartAhead", detail.value)} />
        </FormField>
      </ColumnLayout>
      <FormField label="Change ticket" stretch description="(Optional) Ticket that authorised this policy">
        <Input value={form.ticketNo} onChange={({ detail }) => set("ticketNo", detail.value)} />
      </FormField>
      <FormField label="Status" stretch>
        <Toggle checked={form.enabled} onChange={({ detail }) => set("enabled", detail.checked)}>
          Policy enabled
        </Toggle>
      </FormField>
    </SpaceBetween>
  );

  return (
    <div className="container">
      <Table
        {...collectionProps}
        resizableColumns
        wrapLines
        loading={tableLoading}
        loadingText="Fetching auto-approval policies"
        header={
          <Header
            counter={
              selectedItems.length ? `(${selectedItems.length}/${allItems.length})` : `(${allItems.length})`
            }
            description="Requests from these groups are approved automatically when the policy covers them and the Jira ticket is open and assigned to the requester. Turn the feature on in Settings."
            actions={
              <SpaceBetween size="s" direction="horizontal">
                <Button iconName="refresh" onClick={refresh} />
                <ButtonDropdown
                  items={[
                    { text: "Edit", id: "edit", disabled: selectedItems.length !== 1 },
                    { text: "Delete", id: "delete", disabled: selectedItems.length === 0 },
                  ]}
                  onItemClick={({ detail }) => (detail.id === "delete" ? setDeleteVisible(true) : openEdit())}
                >
                  Actions
                </ButtonDropdown>
                <Button variant="primary" onClick={openAdd}>
                  Add policy
                </Button>
              </SpaceBetween>
            }
          >
            Auto-approval policy
          </Header>
        }
        filter={
          <TextFilter {...filterProps} filteringPlaceholder="Find policy" countText={filteredItemsCount} />
        }
        columnDefinitions={COLUMN_DEFINITIONS}
        visibleColumns={preferences.visibleContent}
        pagination={<Pagination {...paginationProps} />}
        preferences={
          <CollectionPreferences
            title="Preferences"
            confirmLabel="Confirm"
            cancelLabel="Cancel"
            preferences={preferences}
            onConfirm={({ detail }) => setPreferences(detail)}
            pageSizePreference={{
              title: "Page size",
              options: [
                { value: 10, label: "10 policies" },
                { value: 30, label: "30 policies" },
                { value: 50, label: "50 policies" },
              ],
            }}
            visibleContentPreference={{
              title: "Select visible columns",
              options: [
                {
                  label: "Policy properties",
                  options: COLUMN_DEFINITIONS.map((c) => ({ id: c.id, label: c.header })),
                },
              ],
            }}
          />
        }
        items={items}
        selectionType="multi"
      />
      <Modal
        visible={mode !== null}
        onDismiss={() => setMode(null)}
        closeAriaLabel="Close modal"
        size="large"
        header={mode === "add" ? "Add auto-approval policy" : "Edit auto-approval policy"}
      >
        <Form
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setMode(null)}>
                Cancel
              </Button>
              <Button variant="primary" onClick={save} loading={saving}>
                {mode === "add" ? "Add policy" : "Save"}
              </Button>
            </SpaceBetween>
          }
        >
          {formFields}
        </Form>
      </Modal>
      <Modal
        visible={deleteVisible}
        onDismiss={() => setDeleteVisible(false)}
        closeAriaLabel="Close modal"
        size="medium"
        header="Delete auto-approval policy"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteVisible(false)}>
                Cancel
              </Button>
              <Button variant="primary" onClick={remove} loading={saving}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        Requests from {selectedItems.map((i) => i.name).join(", ")} will go to the approvers again.
      </Modal>
    </div>
  );
}

export default AutoApproval;
