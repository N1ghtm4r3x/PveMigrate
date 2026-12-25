"use strict";

/* PveMigrate web interface.
   Everything from the server is untrusted text: build DOM nodes with textContent, never innerHTML. */

class ApiError extends Error {
  constructor(payload) {
    const data = payload && typeof payload === "object" ? payload : {};
    super(data.message || "The request failed.");
    this.name = "ApiError";
    this.code = data.code || "error";
    this.title = data.title || "Something went wrong";
    this.hint = data.hint || "";
    this.errors = Array.isArray(data.errors) ? data.errors : [];
  }
}

function qs(selector, root = document) {
  return root.querySelector(selector);
}

function qsa(selector, root = document) {
  return Array.from(root.querySelectorAll(selector));
}

function el(tag, className = "", text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function byEl(root, name) {
  return qs(`[data-el="${name}"]`, root);
}

function formatDuration(value) {
  const total = Math.max(0, Math.round(Number(value) || 0));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (hours > 0) return `${hours}h ${minutes}m ${seconds}s`;
  if (minutes > 0) return `${minutes}m ${seconds}s`;
  return `${seconds}s`;
}

function formatBytes(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "unknown";
  let size = Math.max(0, Number(value));
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  if (index === 0) return `${Math.round(size)} B`;
  const digits = size >= 10 ? 0 : 1;
  return `${size.toFixed(digits)} ${units[index]}`;
}

function labelKind(type) {
  return type === "qemu" ? "VM" : "CT";
}

function longKind(type) {
  return type === "qemu" ? "VM" : "container";
}

function topologyLabel(probe) {
  if (!probe) return "";
  return probe.topology === "cluster" ? "Cluster" : "Single node";
}

function plural(count, one, many) {
  return `${count} ${count === 1 ? one : many}`;
}

const state = {
  view: "connect",
  sides: {
    source: { config: null, probe: null, connected: false, loading: false },
    target: { config: null, probe: null, connected: false, loading: false },
  },
  guestQuery: "",
  selectedGuest: null,
  targetNode: "",
  targetVmid: "",
  targetStorage: "",
  targetBridge: "",
  startAfter: true,
  deleteSource: false,
  removeRootOnly: false,
  targetRestoreUsername: "root@pam",
  targetRestorePassword: "",
  preflight: null,
  preflightLoading: false,
  preflightError: null,
  vmidError: false,
  preflightSeq: 0,
  preflightTimer: null,
  job: null,
  jobContext: null,
  jobTimer: null,
  logSeq: 0,
  lastJobStatus: null,
  modalOpen: false,
  submitting: false,
  lastFocus: null,
};

const dom = {
  journeyItems: qsa(".journey li"),
  views: {
    connect: qs("#view-connect"),
    select: qs("#view-select"),
    job: qs("#view-job"),
  },
  hosts: {},
  connectSummary: qs('[data-el="connect-summary"]'),
  btnToSelect: qs("#btn-to-select"),
  guestSearch: qs('[data-el="guest-search"]'),
  guestList: qs('[data-el="guest-list"]'),
  guestSub: qs('[data-el="guest-sub"]'),
  guestEmpty: qs('[data-el="guest-empty"]'),
  guestNone: qs('[data-el="guest-none"]'),
  routeSummary: qs('[data-el="route-summary"]'),
  editConnections: qs('[data-el="edit-connections"]'),
  targetNode: qs('[data-el="target-node"]'),
  targetNodeHint: qs('[data-el="target-node-hint"]'),
  targetVmid: qs('[data-el="target-vmid"]'),
  vmidHint: qs('[data-el="vmid-hint"]'),
  useSuggested: qs('[data-el="use-suggested"]'),
  conflict: qs('[data-el="conflict"]'),
  conflictTitle: qs('[data-el="conflict-title"]'),
  conflictText: qs('[data-el="conflict-text"]'),
  targetStorage: qs('[data-el="target-storage"]'),
  targetBridge: qs('[data-el="target-bridge"]'),
  bridgeHint: qs('[data-el="bridge-hint"]'),
  startAfter: qs('[data-el="start-after"]'),
  deleteSource: qs('[data-el="delete-source"]'),
  removeRootOnlyRow: qs('[data-el="remove-root-only-row"]'),
  removeRootOnly: qs('[data-el="remove-root-only"]'),
  restoreAuthRow: qs('[data-el="restore-auth-row"]'),
  restoreUsername: qs('[data-el="restore-username"]'),
  restorePassword: qs('[data-el="restore-password"]'),
  preflightState: qs('[data-el="preflight-state"]'),
  preflightBody: qs('[data-el="preflight-body"]'),
  actionNote: qs('[data-el="action-note"]'),
  openConfirm: qs('[data-el="open-confirm"]'),
  modal: qs('[data-el="modal"]'),
  modalBox: qs('[data-el="modal-box"]'),
  modalTitle: qs('[data-el="modal-title"]'),
  modalList: qs('[data-el="modal-list"]'),
  modalError: qs('[data-el="modal-error"]'),
  modalCancel: qs('[data-el="modal-cancel"]'),
  modalConfirm: qs('[data-el="modal-confirm"]'),
  jobTitle: qs('[data-el="job-title"]'),
  jobSub: qs('[data-el="job-sub"]'),
  jobStatus: qs('[data-el="job-status"]'),
  pollWarning: qs('[data-el="poll-warning"]'),
  jobSuccess: qs('[data-el="job-success"]'),
  successTitle: qs('[data-el="success-title"]'),
  successMessage: qs('[data-el="success-message"]'),
  jobWarnings: qs('[data-el="job-warnings"]'),
  jobError: qs('[data-el="job-error"]'),
  errorTitle: qs('[data-el="error-title"]'),
  errorMessage: qs('[data-el="error-message"]'),
  errorHintBox: qs('[data-el="error-hint-box"]'),
  errorHint: qs('[data-el="error-hint"]'),
  errorNotes: qs('[data-el="error-notes"]'),
  errorBack: qs('[data-el="error-back"]'),
  elapsed: qs('[data-el="elapsed"]'),
  stepsList: qs('[data-el="steps-list"]'),
  successActions: qs('[data-el="success-actions"]'),
  moveAnother: qs('[data-el="move-another"]'),
  successSetup: qs('[data-el="success-setup"]'),
  logScroll: qs('[data-el="log-scroll"]'),
  logLines: qs('[data-el="log-lines"]'),
  logCount: qs('[data-el="log-count"]'),
  logNote: qs('[data-el="log-note"]'),
};

for (const side of ["source", "target"]) {
  const root = qs(`#host-${side}`);
  dom.hosts[side] = {
    root,
    form: byEl(root, "form"),
    status: byEl(root, "status"),
    error: byEl(root, "error"),
    connectBtn: byEl(root, "connect"),
    connected: byEl(root, "connected"),
    version: byEl(root, "version"),
    meta: byEl(root, "meta"),
    endpoint: byEl(root, "endpoint"),
    connectedNote: byEl(root, "connected-note"),
    edit: byEl(root, "edit"),
    options: byEl(root, "target-options"),
    selfsignedRow: byEl(root, "selfsigned-row"),
  };
}

function hostField(side, name) {
  return qs(`[data-field="${name}"]`, dom.hosts[side].root);
}

function hostFields(side, name) {
  return qsa(`[data-field="${name}"]`, dom.hosts[side].root);
}

/* --------------------------------------------------------------------------
   Local API access
   -------------------------------------------------------------------------- */

async function apiFetch(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      method: options.method || "GET",
      headers: {
        Accept: "application/json",
        ...(options.body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: options.body,
      cache: "no-store",
    });
  } catch (error) {
    throw new ApiError({
      code: "local_unreachable",
      title: "Local server not reachable",
      message: "Could not reach the PveMigrate web server.",
      hint: "Check that PveMigrate is still running in the terminal, then try again.",
    });
  }
  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch (error) {
      payload = null;
    }
  }
  if (!response.ok) {
    if (payload && payload.error) throw new ApiError(payload.error);
    throw new ApiError({
      code: `http_${response.status}`,
      title: "Request failed",
      message: `The local server returned HTTP ${response.status}.`,
      hint: "Check the terminal where PveMigrate is running.",
    });
  }
  if (!payload || typeof payload !== "object") {
    throw new ApiError({
      code: "bad_response",
      title: "Unexpected response",
      message: "The local server returned an empty or invalid response.",
      hint: "Check the terminal where PveMigrate is running.",
    });
  }
  return payload;
}

function inlineErrorNodes(container, error, fallbackTitle = "Something went wrong") {
  container.replaceChildren();
  container.append(el("strong", "", error && error.title ? error.title : fallbackTitle));
  container.append(el("p", "", error && error.message ? error.message : "The request failed."));
  if (error && error.hint) {
    container.append(el("p", "hint", `What to try: ${error.hint}`));
  }
}

function clearSideError(side) {
  const box = dom.hosts[side].error;
  box.hidden = true;
  box.replaceChildren();
}

/* --------------------------------------------------------------------------
   Step 1: connections
   -------------------------------------------------------------------------- */

function readSideConfig(side) {
  const root = dom.hosts[side].root;
  const checked = qs(`input[name="${side}-auth"]:checked`, root);
  // The target always uses an API token: Proxmox remote migration requires it.
  const authType = side === "target" ? "token" : (checked ? checked.value : "password");
  const val = (name) => hostField(side, name).value.trim();
  const passwordField = hostField(side, "password");
  return {
    url: val("url"),
    auth_type: authType,
    username: authType === "password" ? (val("username") || "root@pam") : "",
    password: authType === "password" && passwordField ? passwordField.value : "",
    token_id: authType === "token" ? val("token_id") : "",
    token_secret: authType === "token" ? val("token_secret") : "",
    verify_tls: !hostField(side, "allow_self_signed").checked,
    migrate_host: side === "target" ? val("migrate_host") : "",
  };
}

function toggleAuthGroups(side) {
  const root = dom.hosts[side].root;
  const checked = qs(`input[name="${side}-auth"]:checked`, root);
  if (!checked) return;
  const authType = checked.value;
  qsa("[data-auth-group]", root).forEach((group) => {
    group.hidden = group.dataset.authGroup !== authType;
  });
}

function setSideBusy(side, busy) {
  const st = state.sides[side];
  st.loading = busy;
  qsa("input, button", dom.hosts[side].form).forEach((control) => {
    control.disabled = busy;
  });
  if (!busy) {
    // After an error the form is active again. Hidden auth inputs stay enabled.
    qsa("input", dom.hosts[side].form).forEach((control) => {
      control.disabled = false;
    });
  }
  renderSide(side);
}

function renderSide(side) {
  const st = state.sides[side];
  const h = dom.hosts[side];
  h.root.classList.toggle("is-connected", st.connected);
  h.form.hidden = st.connected;
  h.connected.hidden = !st.connected;

  if (st.loading) {
    h.status.textContent = "Connecting…";
    h.status.className = "host-status is-loading";
  } else if (st.connected) {
    h.status.textContent = "Connected";
    h.status.className = "host-status is-connected";
  } else {
    h.status.textContent = "Not connected";
    h.status.className = "host-status";
  }

  h.connectBtn.classList.toggle("is-busy", st.loading);
  h.connectBtn.disabled = st.loading || st.connected;

  if (st.connected && st.probe && st.config) {
    const probe = st.probe;
    h.version.textContent = probe.version || "unknown";
    let meta = `${topologyLabel(probe)} · ${plural(probe.node_count, "node", "nodes")}`;
    if (side === "source") meta += ` · ${plural(probe.guest_count, "guest", "guests")}`;
    h.meta.textContent = meta;
    h.endpoint.textContent = st.config.url;
    h.connectedNote.textContent = side === "source"
      ? `Pick a guest to move from ${probe.node_count === 1 ? "this node" : "these nodes"}. The API account needs permission to read and migrate guests.`
      : "Choose the target node, disk storage, and bridge. Proxmox signs in to the target with this API token and connects directly to the node for the migration.";
  }
}

async function connectSide(side) {
  const st = state.sides[side];
  if (st.loading) return;
  const h = dom.hosts[side];
  clearSideError(side);
  h.selfsignedRow.classList.remove("is-highlighted");
  const config = readSideConfig(side);

  st.loading = true;
  setSideBusy(side, true);
  renderConnectFooter();

  try {
    const probe = await apiFetch("/api/probe", {
      method: "POST",
      body: JSON.stringify({ side: config }),
    });
    st.config = config;
    st.probe = probe;
    st.connected = true;
    st.loading = false;
    resetMoveState();
    setSideBusy(side, false);
    renderSide(side);
    renderConnectFooter();
  } catch (error) {
    st.loading = false;
    st.connected = false;
    st.probe = null;
    st.config = null;
    setSideBusy(side, false);
    renderSide(side);
    if (error.code === "tls_untrusted") {
      h.selfsignedRow.classList.add("is-highlighted");
      hostField(side, "allow_self_signed").focus();
    } else if (h.options && ["invalid_migrate_host"].includes(error.code)) {
      h.options.open = true;
    }
    inlineErrorNodes(h.error, error, "Could not connect");
    h.error.hidden = false;
    renderConnectFooter();
  }
}

function editSide(side) {
  const st = state.sides[side];
  st.connected = false;
  st.probe = null;
  st.config = null;
  resetMoveState();
  renderSide(side);
  renderConnectFooter();
  const input = hostField(side, "url");
  if (input && !dom.hosts[side].form.hidden) input.focus();
}

function renderConnectFooter() {
  const source = state.sides.source;
  const target = state.sides.target;
  let text;
  if (source.connected && target.connected) {
    text = `Ready: ${topologyLabel(source.probe)} → ${topologyLabel(target.probe)}. Both hosts are connected.`;
  } else if (source.connected) {
    text = "Source is connected. Connect the target host to continue.";
  } else if (target.connected) {
    text = "Target is connected. Connect the source host to continue.";
  } else {
    text = "Connect both hosts to continue.";
  }
  dom.connectSummary.textContent = text;
  const busy = source.loading || target.loading;
  dom.btnToSelect.disabled = !(source.connected && target.connected && !busy);
}

/* --------------------------------------------------------------------------
   View switching
   -------------------------------------------------------------------------- */

function showView(name) {
  state.view = name;
  for (const [key, view] of Object.entries(dom.views)) {
    view.hidden = key !== name;
  }
  updateJourney();
}

function updateJourney() {
  const order = ["connect", "select", "job"];
  const currentIndex = order.indexOf(state.view);
  dom.journeyItems.forEach((item, index) => {
    item.classList.remove("is-current", "is-done", "is-failed");
    item.removeAttribute("aria-current");
    const num = qs("[data-journey-num]", item);
    let label = String(index + 1);
    if (state.view === "job" && state.job) {
      if (index < 2) {
        item.classList.add("is-done");
        label = "✓";
      } else if (state.job.status === "success") {
        item.classList.add("is-done");
        label = "✓";
      } else if (state.job.status === "failed") {
        item.classList.add("is-failed");
        label = "×";
      } else {
        item.classList.add("is-current");
        item.setAttribute("aria-current", "step");
      }
    } else if (index < currentIndex) {
      item.classList.add("is-done");
      label = "✓";
    } else if (index === currentIndex) {
      item.classList.add("is-current");
      item.setAttribute("aria-current", "step");
    }
    num.textContent = label;
  });
}

function resetMoveState() {
  state.selectedGuest = null;
  state.guestQuery = "";
  if (dom.guestSearch) dom.guestSearch.value = "";
  state.targetNode = "";
  state.targetVmid = "";
  state.targetStorage = "";
  state.targetBridge = "";
  state.startAfter = true;
  state.deleteSource = false;
  state.removeRootOnly = false;
  state.targetRestoreUsername = "root@pam";
  state.targetRestorePassword = "";
  state.preflight = null;
  state.preflightError = null;
  state.preflightLoading = false;
  state.vmidError = false;
  state.preflightSeq += 1;
  clearTimeout(state.preflightTimer);
  state.preflightTimer = null;
  state.job = null;
  state.jobContext = null;
  state.lastJobStatus = null;
  state.logSeq = 0;
  clearTimeout(state.jobTimer);
  state.jobTimer = null;
  if (dom.deleteSource) dom.deleteSource.checked = false;
  if (dom.removeRootOnly) dom.removeRootOnly.checked = false;
  if (dom.restoreUsername) dom.restoreUsername.value = "root@pam";
  if (dom.restorePassword) dom.restorePassword.value = "";
}

function goToConnect() {
  if (state.view === "job" && state.job && state.job.status === "running") return;
  state.view = "connect";
  showView("connect");
  renderSide("source");
  renderSide("target");
  renderConnectFooter();
  window.scrollTo({ top: 0, behavior: "auto" });
}

function goToSelect() {
  if (!(state.sides.source.connected && state.sides.target.connected)) return;
  if (!state.selectedGuest && !state.targetNode) {
    state.targetNode = defaultTargetNodeFromProbe();
  }
  state.view = "select";
  showView("select");
  renderSelect();
  window.scrollTo({ top: 0, behavior: "auto" });
}

/* --------------------------------------------------------------------------
   Step 2: guest picker, landing controls, preflight
   -------------------------------------------------------------------------- */

function buildMoveRequest() {
  const guest = state.selectedGuest;
  const targetConfig = { ...state.sides.target.config };
  if (state.removeRootOnly) {
    targetConfig.restore_username = state.targetRestoreUsername.trim();
    targetConfig.restore_password = state.targetRestorePassword;
  }
  return {
    source: state.sides.source.config,
    target: targetConfig,
    guest: { vmid: guest.vmid, type: guest.type },
    target_node: state.targetNode,
    target_vmid: Number(state.targetVmid),
    target_storage: state.targetStorage,
    target_bridge: state.targetBridge,
    start_after: state.startAfter,
    delete_source: state.deleteSource,
    remove_root_only: state.removeRootOnly,
  };
}

function targetNodesSource() {
  if (state.preflight && state.preflight.target && Array.isArray(state.preflight.target.nodes)) {
    return state.preflight.target.nodes;
  }
  return (state.sides.target.probe && state.sides.target.probe.nodes) || [];
}

function defaultTargetNodeFromProbe() {
  const nodes = (state.sides.target.probe && state.sides.target.probe.nodes) || [];
  const online = nodes.find((node) => node.online);
  if (online) return online.node;
  return "";
}

function ensureTargetNode() {
  const nodes = targetNodesSource();
  if (!state.targetNode || !nodes.some((node) => node.node === state.targetNode)) {
    const online = nodes.find((node) => node.online);
    state.targetNode = online ? online.node : "";
  }
}

function renderSelectHeader() {
  const source = state.sides.source.probe;
  const target = state.sides.target.probe;
  if (!source || !target) return;
  dom.routeSummary.replaceChildren();

  const makeChip = (label, probe) => {
    const chip = el("span", "route-chip");
    chip.append(el("span", "", label));
    chip.append(el("strong", "", `${topologyLabel(probe)} · ${plural(probe.node_count, "node", "nodes")}`));
    return chip;
  };

  dom.routeSummary.append(
    makeChip("Source", source),
    el("span", "route-arrow", "→"),
    makeChip("Target", target)
  );
}

function renderGuestList() {
  const probe = state.sides.source.probe;
  const guests = (probe && probe.guests) || [];
  const query = state.guestQuery.trim().toLowerCase();
  dom.guestList.replaceChildren();

  dom.guestSub.textContent = `${plural(probe ? probe.node_count : 0, "node", "nodes")} · ${plural(guests.length, "guest", "guests")}`;

  if (!guests.length) {
    dom.guestEmpty.hidden = true;
    dom.guestNone.hidden = false;
    return;
  }
  dom.guestNone.hidden = true;

  const filtered = guests.filter((guest) => {
    if (!query) return true;
    const haystack = [
      guest.name,
      String(guest.vmid),
      guest.node,
      guest.type,
      guest.type === "qemu" ? "vm" : "ct container lxc",
    ].join(" ").toLowerCase();
    return haystack.includes(query);
  });

  if (!filtered.length) {
    dom.guestEmpty.hidden = false;
    return;
  }
  dom.guestEmpty.hidden = true;

  for (const guest of filtered) {
    const selected = !!state.selectedGuest
      && state.selectedGuest.type === guest.type
      && state.selectedGuest.vmid === guest.vmid;
    const row = el("button", `guest-row${selected ? " is-selected" : ""}`);
    row.type = "button";
    row.setAttribute("aria-pressed", selected ? "true" : "false");

    const kind = el("span", `guest-kind kind-${guest.type}`, labelKind(guest.type));
    const main = el("span", "guest-main");
    main.append(el("span", "guest-name", guest.name || `${labelKind(guest.type)} ${guest.vmid}`));
    const meta = el("span", "guest-meta");
    meta.append(document.createTextNode(`ID ${guest.vmid} · on ${guest.node} · `));
    const size = el("span", "mono", guest.maxdisk ? formatBytes(guest.maxdisk) : "size unknown");
    meta.append(size);
    main.append(meta);

    const running = guest.status === "running";
    const status = el("span", `guest-state${running ? " is-running" : " is-stopped"}`);
    const dot = el("span", "state-dot");
    dot.setAttribute("aria-hidden", "true");
    status.append(dot, document.createTextNode(running ? "Running" : "Stopped"));

    row.append(kind, main, status);
    row.addEventListener("click", () => selectGuest(guest));
    dom.guestList.append(row);
  }
}

function renderTargetNodes() {
  const nodes = targetNodesSource();
  const select = dom.targetNode;
  select.replaceChildren();

  if (!nodes.length) {
    const option = el("option", "", "No target nodes found");
    option.value = "";
    select.append(option);
    select.disabled = true;
    dom.targetNodeHint.textContent = "";
    return;
  }

  ensureTargetNode();

  for (const node of nodes) {
    const option = el("option", "", node.online ? node.node : `${node.node} — offline`);
    option.value = node.node;
    option.disabled = !node.online;
    select.append(option);
  }

  if (state.targetNode) {
    select.value = state.targetNode;
  } else {
    select.selectedIndex = -1;
  }

  const hasOnline = nodes.some((node) => node.online);
  select.disabled = !state.selectedGuest || !hasOnline;
  const onlineCount = nodes.filter((node) => node.online).length;
  if (!hasOnline) {
    dom.targetNodeHint.textContent = "No node on the target is online. Bring a node online and reconnect.";
  } else if (nodes.length === 1) {
    dom.targetNodeHint.textContent = "The target has one node.";
  } else {
    dom.targetNodeHint.textContent = `${onlineCount} of ${nodes.length} nodes online. Choose where the guest lands.`;
  }
}

function storageOptionLabel(option) {
  const free = option.avail === null || option.avail === undefined
    ? "free space unknown"
    : `${formatBytes(option.avail)} free`;
  return `${option.storage} · ${free}${option.active ? "" : " · inactive"}`;
}

function setPlaceholderSelect(select, text) {
  select.replaceChildren();
  const option = el("option", "", text);
  option.value = "";
  select.append(option);
  select.disabled = true;
}

function renderStorageSelect(select, options, effective, emptyText) {
  select.replaceChildren();
  if (!Array.isArray(options) || !options.length) {
    setPlaceholderSelect(select, emptyText);
    return;
  }
  for (const option of options) {
    const opt = el("option", "", storageOptionLabel(option));
    opt.value = option.storage;
    opt.disabled = !option.active;
    select.append(opt);
  }
  const active = options.filter((option) => option.active);
  const wanted = options.some((option) => option.storage === effective && option.active)
    ? effective
    : (active[0] ? active[0].storage : "");
  if (wanted) {
    select.value = wanted;
    select.disabled = false;
  } else {
    select.selectedIndex = -1;
    select.disabled = true;
  }
}

function renderBridgeSelect(bridges, effective, emptyText) {
  const select = dom.targetBridge;
  select.replaceChildren();
  if (!Array.isArray(bridges) || !bridges.length) {
    setPlaceholderSelect(select, emptyText);
    return;
  }
  for (const bridge of bridges) {
    const opt = el("option", "", bridge);
    opt.value = bridge;
    select.append(opt);
  }
  const wanted = bridges.includes(effective) ? effective : bridges[0];
  select.value = wanted;
  select.disabled = false;
}

function renderTargetSelects() {
  const hasGuest = !!state.selectedGuest;
  const plan = state.preflight;
  dom.bridgeHint.textContent = "All network cards of the guest connect to this bridge.";
  if (!hasGuest) {
    setPlaceholderSelect(dom.targetStorage, "Select a guest first");
    setPlaceholderSelect(dom.targetBridge, "Select a guest first");
    return;
  }
  if (!plan) {
    const placeholder = state.vmidError
      ? "Enter a valid VM ID first"
      : state.preflightError
        ? "Target options not available"
        : "Checking target options…";
    setPlaceholderSelect(dom.targetStorage, placeholder);
    setPlaceholderSelect(dom.targetBridge, placeholder);
    return;
  }
  renderStorageSelect(
    dom.targetStorage,
    plan.target ? plan.target.disk_storages : [],
    state.targetStorage,
    "No disk storage found"
  );
  renderBridgeSelect(
    plan.target ? plan.target.bridges : [],
    state.targetBridge,
    "No bridge found"
  );
  const bridges = (plan.target && plan.target.bridges) || [];
  if (state.targetBridge && bridges.includes(state.targetBridge)) {
    const count = (plan.guest && plan.guest.nic_count) || 0;
    dom.bridgeHint.textContent = count > 1
      ? `All ${count} network cards connect to '${state.targetBridge}'.`
      : `The guest network connects to '${state.targetBridge}'.`;
  }
}

function renderConflict() {
  const plan = state.preflight;
  const conflict = plan ? plan.target_conflict : null;
  const guest = state.selectedGuest;
  if (!conflict || !guest) {
    dom.conflict.hidden = true;
    return;
  }
  dom.conflict.hidden = false;
  dom.conflict.classList.add("is-danger");
  dom.conflictTitle.textContent = `VMID ${conflict.vmid} is already in use on the target.`;
  const kind = labelKind(conflict.type);
  const namePart = conflict.name ? ` (${conflict.name})` : "";
  let detail = "";
  if (conflict.template) {
    detail = " It is a template.";
  } else if (conflict.type !== guest.type) {
    detail = ` It is a ${longKind(conflict.type)}, not a ${longKind(guest.type)}.`;
  } else if (conflict.status === "running") {
    detail = " It is running.";
  } else if (conflict.lock) {
    detail = ` It is locked (${conflict.lock}).`;
  }
  const suggestion = plan.suggested_vmid ? `, for example ${plan.suggested_vmid}` : "";
  dom.conflictText.textContent = `${kind} ${conflict.vmid}${namePart} exists on the target.${detail} Proxmox remote migration creates a new guest and cannot replace it. Choose another target VM ID${suggestion}.`;
}

function applyPlan(plan) {
  const eff = plan.effective || {};
  if (typeof eff.target_node === "string" && eff.target_node) {
    state.targetNode = eff.target_node;
  }
  if (typeof eff.target_vmid === "number" && Number.isFinite(eff.target_vmid)) {
    state.targetVmid = String(eff.target_vmid);
  }
  if (typeof eff.target_storage === "string") state.targetStorage = eff.target_storage;
  if (typeof eff.target_bridge === "string") state.targetBridge = eff.target_bridge;
}

function canPreflight() {
  return !!(
    state.sides.source.connected
    && state.sides.target.connected
    && state.selectedGuest
  );
}

function validVmidValue(value) {
  return /^\d+$/.test(String(value)) && Number(value) >= 100 && Number(value) <= 999999999;
}

function schedulePreflight(delay = 250) {
  clearTimeout(state.preflightTimer);
  state.preflightSeq += 1;
  const seq = state.preflightSeq;

  if (!canPreflight()) {
    state.preflightLoading = false;
    state.preflightError = null;
    state.vmidError = false;
    renderSelect();
    return;
  }
  if (!state.targetNode) {
    state.preflight = null;
    state.preflightLoading = false;
    state.vmidError = false;
    state.preflightError = new ApiError({
      code: "no_online_node",
      title: "No online target node",
      message: "The target host has no online node to migrate the guest to.",
      hint: "Bring a target node online and reconnect, then try again.",
    });
    renderSelect();
    return;
  }
  if (!validVmidValue(state.targetVmid)) {
    state.preflight = null;
    state.preflightError = null;
    state.preflightLoading = false;
    state.vmidError = true;
    renderSelect();
    return;
  }

  state.vmidError = false;
  state.preflightError = null;
  state.preflightLoading = true;
  renderSelect();
  state.preflightTimer = setTimeout(() => {
    runPreflight(seq);
  }, delay);
}

async function runPreflight(seq) {
  if (seq !== state.preflightSeq || state.view !== "select") return;
  const payload = buildMoveRequest();
  try {
    const plan = await apiFetch("/api/preflight", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (seq !== state.preflightSeq || state.view !== "select") return;
    state.preflight = plan;
    state.preflightLoading = false;
    state.preflightError = null;
    applyPlan(plan);
    renderSelect();
  } catch (error) {
    if (seq !== state.preflightSeq || state.view !== "select") return;
    if (error && error.name === "AbortError") return;
    state.preflight = null;
    state.preflightLoading = false;
    state.preflightError = error;
    renderSelect();
  }
}

function selectGuest(guest) {
  const same = state.selectedGuest
    && state.selectedGuest.type === guest.type
    && state.selectedGuest.vmid === guest.vmid;
  if (same) return;
  state.selectedGuest = guest;
  state.targetVmid = String(guest.vmid);
  state.targetStorage = "";
  state.targetBridge = "";
  state.deleteSource = false;
  dom.deleteSource.checked = false;
  state.removeRootOnly = false;
  state.targetRestoreUsername = "root@pam";
  state.targetRestorePassword = "";
  dom.removeRootOnly.checked = false;
  dom.restoreUsername.value = "root@pam";
  dom.restorePassword.value = "";
  state.preflight = null;
  state.preflightError = null;
  state.vmidError = false;
  state.preflightSeq += 1;
  clearTimeout(state.preflightTimer);
  ensureTargetNode();
  schedulePreflight(150);
}

function preflightBadge(text, tone) {
  dom.preflightState.textContent = text;
  dom.preflightState.className = `preflight-state${tone ? ` is-${tone}` : ""}`;
}

function checkItem(issue, tone, glyph) {
  const item = el("div", `check-item is-${tone}`);
  const mark = el("span", "check-glyph", glyph);
  mark.setAttribute("aria-hidden", "true");
  const copy = el("div", "check-copy");
  if (issue.title) copy.append(el("strong", "", issue.title));
  if (issue.message) copy.append(el("p", "", issue.message));
  if (issue.hint) {
    const hint = el("p", "hint");
    hint.append(el("b", "", "What to try: "), document.createTextNode(issue.hint));
    copy.append(hint);
  }
  item.append(mark, copy);
  return item;
}

function renderPreflight() {
  const body = dom.preflightBody;
  body.replaceChildren();
  body.classList.remove("is-stale");

  if (!state.selectedGuest) {
    preflightBadge("Choose a guest", "");
    body.append(el("p", "muted", "Select a guest and a target node to run the checks."));
    return;
  }
  if (state.vmidError) {
    preflightBadge("Needs attention", "error");
    body.append(checkItem({
      title: "Target VM ID is not valid",
      message: "Enter a whole number from 100 to 999999999.",
      hint: "Use a free guest ID on the target, for example the source ID if it is free there.",
    }, "error", "!"));
    return;
  }
  if (state.preflightError) {
    preflightBadge("Check failed", "error");
    body.append(checkItem(state.preflightError, "error", "!"));
    return;
  }
  const plan = state.preflight;
  if (!plan) {
    preflightBadge("Checking…", "loading");
    body.append(el("p", "checking-line", "Checking both hosts, storage, bridge, and migration endpoint…"));
    return;
  }

  if (state.preflightLoading) {
    preflightBadge("Checking…", "loading");
    body.append(el("p", "checking-line", "Rechecking after your change…"));
    body.classList.add("is-stale");
  } else if (plan.ok) {
    if ((plan.warnings || []).length) preflightBadge("Ready with warnings", "warn");
    else preflightBadge("All checks passed", "ok");
  } else {
    preflightBadge("Needs attention", "error");
  }

  (plan.errors || []).forEach((issue) => body.append(checkItem(issue, "error", "!")));
  (plan.warnings || []).forEach((issue) => body.append(checkItem(issue, "warning", "!")));
  (plan.notices || []).forEach((issue) => body.append(checkItem(issue, "notice", "i")));

  if (plan.ok && !(plan.warnings || []).length && !state.preflightLoading) {
    body.append(checkItem({
      title: "All checks passed",
      message: "The guest, target storage, network bridge, and migration endpoint look ready. Review the details and start the move when you are ready.",
    }, "ok", "✓"));
  }
}

function updateActionButton() {
  const guest = state.selectedGuest;
  const plan = state.preflight;
  if (!guest) {
    dom.openConfirm.disabled = true;
    dom.openConfirm.textContent = "Choose a guest";
    dom.actionNote.textContent = "Select a guest from the list to begin.";
    return;
  }
  const kind = labelKind(guest.type);
  dom.openConfirm.textContent = `Move ${kind} ${guest.vmid} to ${state.targetNode || "target"}`;
  const ready = !!plan && plan.ok && !state.preflightLoading && !state.preflightError && !state.vmidError;
  dom.openConfirm.disabled = !ready;

  if (state.vmidError) {
    dom.actionNote.textContent = "Enter a valid target VM ID to continue.";
  } else if (state.preflightError) {
    dom.actionNote.textContent = "The checks could not finish. Fix the problem above and try again.";
  } else if (!plan || state.preflightLoading) {
    dom.actionNote.textContent = "Checking the move before anything changes.";
  } else if (!plan.ok) {
    dom.actionNote.textContent = "Fix the errors above to continue.";
  } else if ((plan.warnings || []).length) {
    dom.actionNote.textContent = "Ready to move. Review the warnings, then confirm the details.";
  } else {
    dom.actionNote.textContent = "Ready to move. You will confirm the details next.";
  }
}

function renderSelect() {
  renderSelectHeader();
  renderGuestList();
  renderTargetNodes();

  const hasGuest = !!state.selectedGuest;
  const plan = state.preflight;

  dom.targetVmid.disabled = !hasGuest;
  if (dom.targetVmid.value !== state.targetVmid) dom.targetVmid.value = state.targetVmid;
  dom.vmidHint.textContent = state.vmidError
    ? "Enter a whole number from 100 to 999999999."
    : "VMs and containers share IDs on a Proxmox host.";
  dom.vmidHint.classList.toggle("is-error-text", state.vmidError);

  if (plan && plan.suggested_vmid && String(plan.suggested_vmid) !== state.targetVmid) {
    dom.useSuggested.hidden = false;
    dom.useSuggested.textContent = `Use ${plan.suggested_vmid}`;
  } else {
    dom.useSuggested.hidden = true;
  }

  renderTargetSelects();
  renderConflict();
  dom.startAfter.checked = state.startAfter;
  dom.deleteSource.checked = state.deleteSource;
  const rootOnly = !!(plan && Array.isArray(plan.root_only) && plan.root_only.length);
  const showRemove = !!(hasGuest && (rootOnly || state.removeRootOnly));
  dom.removeRootOnlyRow.hidden = !showRemove;
  dom.removeRootOnly.checked = state.removeRootOnly;
  dom.restoreAuthRow.hidden = !(showRemove && state.removeRootOnly);
  if (dom.restoreUsername.value !== state.targetRestoreUsername) {
    dom.restoreUsername.value = state.targetRestoreUsername;
  }
  if (dom.restorePassword.value !== state.targetRestorePassword) {
    dom.restorePassword.value = state.targetRestorePassword;
  }
  renderPreflight();
  updateActionButton();
}

/* --------------------------------------------------------------------------
   Confirmation modal
   -------------------------------------------------------------------------- */

function renderModalError(error) {
  inlineErrorNodes(dom.modalError, error, "Could not start the move");
  dom.modalError.hidden = false;
}

function hideModalError() {
  dom.modalError.hidden = true;
  dom.modalError.replaceChildren();
}

function openConfirmModal() {
  const guest = state.selectedGuest;
  const plan = state.preflight;
  if (!guest || !plan || !plan.ok || state.preflightLoading) return;

  const kind = labelKind(guest.type);
  const kindLong = longKind(guest.type);
  const namePart = guest.name ? ` (${guest.name})` : "";
  const srcNode = plan.source.node;
  const tgtNode = state.targetNode;
  const tgtVmid = state.targetVmid;
  const removeRootOnly = !!(plan.effective && plan.effective.remove_root_only);
  const items = [];

  if (removeRootOnly) {
    if (guest.status === "running") {
      items.push({ text: `${kind} ${guest.vmid}${namePart} will be shut down gracefully on ${srcNode} so PveMigrate can remove its restricted settings.` });
    } else {
      items.push({ text: `${kind} ${guest.vmid}${namePart} is already stopped on ${srcNode}.` });
    }
    items.push({ text: "PveMigrate removes the settings that need root@pam, migrates the guest offline, then restores the settings on the target before it starts." });
  } else if (guest.status === "running" && state.startAfter && guest.type === "qemu") {
    items.push({ text: `${kind} ${guest.vmid}${namePart} will migrate live to ${tgtNode}. It keeps running during the move with little or no downtime.` });
  } else if (guest.status === "running" && state.startAfter) {
    items.push({ text: `${kind} ${guest.vmid}${namePart} will restart during the migration to ${tgtNode}, then run on the target.` });
  } else if (guest.status === "running") {
    items.push({ text: `${kind} ${guest.vmid}${namePart} will be shut down gracefully on ${srcNode} before the offline migration.` });
  } else {
    items.push({ text: `${kind} ${guest.vmid}${namePart} is already stopped on ${srcNode}.` });
  }
  items.push({
    text: `Proxmox will migrate it directly to storage '${state.targetStorage}' on ${tgtNode} as ${kind} ${tgtVmid}. Its network cards will connect to bridge '${state.targetBridge}'.`,
  });
  if (state.startAfter) {
    if (removeRootOnly) {
      items.push({ text: `After the settings are restored, the guest will be started on ${tgtNode}.` });
    } else {
      items.push({ text: guest.status === "running" && guest.type === "qemu"
        ? `The guest will be running on ${tgtNode} when the move finishes.`
        : `The guest will be started on ${tgtNode} when the move finishes.` });
    }
  } else {
    items.push({ text: `Start on target is off. The guest will stay stopped on ${tgtNode}.` });
  }
  if (state.deleteSource) {
    items.push({
      text: `The source guest and its disks on ${srcNode} will be deleted after a successful migration.`,
      danger: true,
    });
  } else {
    items.push({ text: `Proxmox will keep the source guest on ${srcNode} in a stopped state after the move.` });
  }
  items.push({
    text: removeRootOnly
      ? "If the move fails, PveMigrate tries to restore the removed settings on the source and keep the source guest running or start it again."
      : "If the move fails, PveMigrate tries to keep the source guest running or start it again.",
  });

  dom.modalTitle.textContent = `Move ${kind} ${guest.vmid} to ${tgtNode}?`;
  dom.modalList.replaceChildren();
  for (const item of items) {
    dom.modalList.append(el("li", item.danger ? "is-danger" : "", item.text));
  }
  hideModalError();

  let confirmLabel = "Start move";
  if (removeRootOnly) {
    confirmLabel = guest.status === "running" ? "Shut down and move" : "Start move";
  } else if (guest.status === "running" && state.startAfter && guest.type === "qemu") {
    confirmLabel = "Start live move";
  } else if (guest.status === "running" && state.startAfter) {
    confirmLabel = "Restart and move";
  } else if (guest.status === "running") {
    confirmLabel = "Shut down and move";
  }
  dom.modalConfirm.textContent = confirmLabel;
  dom.modalConfirm.disabled = false;
  dom.modalConfirm.classList.remove("is-busy");
  dom.modalCancel.disabled = false;
  state.lastFocus = document.activeElement;
  state.modalOpen = true;
  dom.modal.hidden = false;
  document.body.classList.add("modal-open");
  dom.modalCancel.focus();
}

function closeModal(restoreFocus = true) {
  if (state.submitting) return;
  dom.modal.hidden = true;
  state.modalOpen = false;
  document.body.classList.remove("modal-open");
  hideModalError();
  dom.modalConfirm.classList.remove("is-busy");
  if (restoreFocus && state.lastFocus && typeof state.lastFocus.focus === "function") {
    state.lastFocus.focus();
  }
}

async function submitMove() {
  if (state.submitting) return;
  state.submitting = true;
  dom.modalConfirm.disabled = true;
  dom.modalCancel.disabled = true;
  dom.modalConfirm.classList.add("is-busy");
  hideModalError();

  const guest = state.selectedGuest;
  const plan = state.preflight;
  const payload = buildMoveRequest();
  const context = {
    kindLabel: labelKind(guest.type),
    kindLong: longKind(guest.type),
    vmid: guest.vmid,
    name: guest.name || "",
    sourceNode: plan.source.node,
    targetNode: payload.target_node,
    targetVmid: payload.target_vmid,
    targetStorage: payload.target_storage,
    targetBridge: payload.target_bridge,
    startAfter: payload.start_after,
    deleteSource: payload.delete_source,
  };

  try {
    const snapshot = await apiFetch("/api/jobs", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.submitting = false;
    dom.modalConfirm.disabled = false;
    dom.modalCancel.disabled = false;
    dom.modalConfirm.classList.remove("is-busy");
    closeModal(false);
    startJobView(snapshot, context);
  } catch (error) {
    state.submitting = false;
    dom.modalConfirm.disabled = false;
    dom.modalCancel.disabled = false;
    dom.modalConfirm.classList.remove("is-busy");
    renderModalError(error);
    dom.modalConfirm.focus();
  }
}

/* --------------------------------------------------------------------------
   Step 3: job view
   -------------------------------------------------------------------------- */

function startJobView(snapshot, context) {
  state.jobContext = context;
  state.job = snapshot;
  state.lastJobStatus = null;
  state.logSeq = 0;
  dom.logLines.replaceChildren();
  dom.logCount.textContent = "0 lines";
  dom.logNote.hidden = false;
  dom.logScroll.scrollTop = 0;
  dom.pollWarning.hidden = true;
  dom.jobSuccess.hidden = true;
  dom.jobError.hidden = true;
  dom.successActions.hidden = true;
  clearTimeout(state.jobTimer);

  state.view = "job";
  showView("job");
  renderJob(snapshot);
  window.scrollTo({ top: 0, behavior: "auto" });
  schedulePoll(snapshot.id, 500);
}

function renderJobHeader(job) {
  const ctx = state.jobContext;
  if (!ctx) return;
  const destId = ctx.targetVmid || ctx.vmid;
  const remapped = destId !== ctx.vmid;
  if (job.status === "running") {
    dom.jobTitle.textContent = remapped
      ? `Moving ${ctx.kindLabel} ${ctx.vmid} to ${ctx.targetNode} as ${ctx.kindLabel} ${destId}`
      : `Moving ${ctx.kindLabel} ${ctx.vmid} to ${ctx.targetNode}`;
  } else if (job.status === "success") {
    dom.jobTitle.textContent = `${ctx.kindLabel} ${destId} is on ${ctx.targetNode}`;
  } else {
    dom.jobTitle.textContent = "Move stopped";
  }
  const name = ctx.name ? `${ctx.name} · ` : "";
  const timing = job.status === "running"
    ? `Elapsed ${formatDuration(job.elapsed_seconds)}`
    : `Finished in ${formatDuration(job.elapsed_seconds)}`;
  dom.jobSub.textContent = `${name}${ctx.sourceNode} → ${ctx.targetNode} · ${timing}`;
  dom.jobStatus.textContent = job.status === "running" ? "Running" : job.status === "success" ? "Done" : "Failed";
  dom.jobStatus.className = `job-status is-${job.status}`;
}

function renderSteps(job) {
  const meta = {
    pending: "Waiting",
    running: "In progress",
    done: "Done",
    skipped: "Skipped",
    failed: "Failed",
    warning: "Done with warnings",
  };
  const glyphs = {
    done: "✓",
    skipped: "–",
    failed: "×",
    warning: "!",
  };
  dom.stepsList.replaceChildren();
  job.steps.forEach((step, index) => {
    const stepState = step.state || "pending";
    const li = el("li", `task-step is-${stepState}`);
    li.dataset.step = step.id;

    const mark = el("span", "step-mark", stepState === "running" ? "" : (glyphs[stepState] || String(index + 1)));
    mark.setAttribute("aria-hidden", "true");

    const copy = el("div", "step-copy");
    const titleRow = el("div", "step-title-row");
    titleRow.append(el("h3", "", step.title), el("span", "step-state", meta[stepState] || "Waiting"));
    copy.append(titleRow);
    if (step.detail) copy.append(el("p", "step-detail", step.detail));

    li.append(mark, copy);
    dom.stepsList.append(li);
  });
}

function renderSuccess(job) {
  if (job.status !== "success" || !job.result) {
    dom.jobSuccess.hidden = true;
    return;
  }
  const result = job.result;
  const ctx = state.jobContext || {};
  const kind = result.guest_type === "qemu" ? "VM" : "CT";
  dom.jobSuccess.hidden = false;
  const timing = formatDuration(job.elapsed_seconds);
  const sourceNote = result.source_deleted
    ? `Proxmox deleted the source guest and its disks from ${result.source_node}.`
    : (result.source_kept
      ? `The source guest stays stopped on ${result.source_node}.`
      : `Check the source node ${result.source_node} for the old guest.`);
  let settingsNote = "";
  if (result.settings_removed) {
    if (result.target_settings_restored) {
      settingsNote = result.source_kept && result.source_settings_restored
        ? " The restricted settings were restored on the target and on the source copy."
        : " The restricted settings were restored on the target.";
    } else {
      settingsNote = " The restricted settings were not restored on the target. Add them on the target in the Proxmox web interface.";
    }
  }
  if (result.running) {
    dom.successTitle.textContent = `${kind} ${result.target_vmid} is running on ${result.target_node}`;
    dom.successMessage.textContent = `The migration finished in ${timing}. ${sourceNote}${settingsNote}`;
  } else {
    dom.successTitle.textContent = `${kind} ${result.target_vmid} is stopped on ${result.target_node}`;
    const keptNote = result.source_deleted
      ? `Proxmox deleted the source guest and its disks from ${result.source_node}.`
      : (result.source_kept
        ? `The source guest also stays stopped on ${result.source_node}.`
        : `Check the source node ${result.source_node} for the old guest.`);
    dom.successMessage.textContent = `The migration finished in ${timing}. Start on target was off, so the guest is stopped on the target. ${keptNote}${settingsNote}`;
  }

  dom.jobWarnings.replaceChildren();
  const warnings = job.warnings || [];
  if (warnings.length) {
    dom.jobWarnings.hidden = false;
    for (const warning of warnings) {
      const row = el("div", "job-warning");
      row.append(el("strong", "", warning.message || "Warning"));
      if (warning.hint) row.append(document.createTextNode(` ${warning.hint}`));
      dom.jobWarnings.append(row);
    }
  } else {
    dom.jobWarnings.hidden = true;
  }
  dom.successActions.hidden = false;
}

function renderError(job) {
  if (job.status !== "failed" || !job.error) {
    dom.jobError.hidden = true;
    return;
  }
  const error = job.error;
  dom.jobError.hidden = false;
  dom.errorTitle.textContent = error.title || "Move failed";
  dom.errorMessage.textContent = error.message || "The move stopped before it finished.";
  if (error.hint) {
    dom.errorHintBox.hidden = false;
    dom.errorHint.textContent = error.hint;
  } else {
    dom.errorHintBox.hidden = true;
    dom.errorHint.textContent = "";
  }
  dom.errorNotes.replaceChildren();
  const notes = Array.isArray(error.notes) ? error.notes : [];
  if (notes.length) {
    dom.errorNotes.hidden = false;
    for (const note of notes) dom.errorNotes.append(el("li", "", note));
  } else {
    dom.errorNotes.hidden = true;
  }
}

function appendLogs(job) {
  const scroll = dom.logScroll;
  const nearBottom = scroll.scrollHeight - scroll.scrollTop - scroll.clientHeight < 90;
  let added = false;
  for (const line of job.logs || []) {
    if (!line || typeof line.seq !== "number" || line.seq <= state.logSeq) continue;
    const li = el("li", `log-line level-${line.level || "info"}`);
    li.append(el("span", "log-time", line.time || ""), el("span", "log-text", line.text || ""));
    dom.logLines.append(li);
    state.logSeq = line.seq;
    added = true;
  }
  if (added) {
    while (dom.logLines.children.length > 1400) {
      dom.logLines.removeChild(dom.logLines.firstElementChild);
    }
    const count = dom.logLines.children.length;
    dom.logCount.textContent = `${count} ${count === 1 ? "line" : "lines"}`;
    dom.logNote.hidden = true;
    if (nearBottom) scroll.scrollTop = scroll.scrollHeight;
  }
}

function renderJob(job) {
  const previousStatus = state.lastJobStatus;
  state.job = job;
  renderJobHeader(job);
  dom.elapsed.textContent = job.status === "running"
    ? `Elapsed ${formatDuration(job.elapsed_seconds)}`
    : `Finished in ${formatDuration(job.elapsed_seconds)}`;
  renderSteps(job);
  renderSuccess(job);
  renderError(job);
  appendLogs(job);
  dom.pollWarning.hidden = true;

  if (job.status !== previousStatus) {
    state.lastJobStatus = job.status;
    updateJourney();
    if (state.view === "job") {
      if (job.status === "success") {
        requestAnimationFrame(() => dom.successTitle.focus({ preventScroll: true }));
      } else if (job.status === "failed") {
        requestAnimationFrame(() => dom.errorTitle.focus({ preventScroll: true }));
      }
    }
  }
}

function schedulePoll(jobId, delay) {
  clearTimeout(state.jobTimer);
  state.jobTimer = setTimeout(() => pollJob(jobId), delay);
}

async function pollJob(jobId) {
  if (state.view !== "job" || !state.job || state.job.id !== jobId) return;
  try {
    const job = await apiFetch(`/api/jobs/${jobId}`, { method: "GET" });
    if (state.view !== "job" || !state.job || state.job.id !== jobId) return;
    renderJob(job);
    if (job.status === "running") {
      schedulePoll(jobId, 600);
    }
  } catch (error) {
    if (state.view !== "job" || !state.job || state.job.id !== jobId) return;
    dom.pollWarning.hidden = false;
    if (error.code === "job_not_found") {
      dom.pollWarning.textContent = "This move is no longer available. The local server may have restarted.";
      return;
    }
    dom.pollWarning.textContent = "Lost contact with the local PveMigrate server. Retrying…";
    schedulePoll(jobId, 1500);
  }
}

async function refreshProbesQuiet() {
  const jobs = [];
  for (const side of ["source", "target"]) {
    const st = state.sides[side];
    if (st.connected && st.config) {
      jobs.push(
        apiFetch("/api/probe", { method: "POST", body: JSON.stringify({ side: st.config }) })
          .then((probe) => { if (state.sides[side].connected) state.sides[side].probe = probe; })
          .catch(() => {})
      );
    }
  }
  await Promise.all(jobs);
}

async function returnToSelect(keepSelection) {
  clearTimeout(state.jobTimer);
  state.jobTimer = null;
  state.job = null;
  state.jobContext = null;
  state.lastJobStatus = null;
  state.logSeq = 0;
  dom.logLines.replaceChildren();
  dom.logCount.textContent = "0 lines";
  dom.logNote.hidden = false;
  dom.jobSuccess.hidden = true;
  dom.jobError.hidden = true;
  dom.pollWarning.hidden = true;
  dom.successActions.hidden = true;

  if (!keepSelection) {
    state.selectedGuest = null;
    state.guestQuery = "";
    dom.guestSearch.value = "";
    state.targetVmid = "";
    state.targetNode = defaultTargetNodeFromProbe();
    state.targetStorage = "";
    state.targetBridge = "";
    state.startAfter = true;
    state.deleteSource = false;
    state.removeRootOnly = false;
    state.targetRestoreUsername = "root@pam";
    state.targetRestorePassword = "";
    dom.deleteSource.checked = false;
    dom.removeRootOnly.checked = false;
    dom.restoreUsername.value = "root@pam";
    dom.restorePassword.value = "";
  }
  state.preflight = null;
  state.preflightError = null;
  state.vmidError = false;
  state.preflightLoading = !!(keepSelection && state.selectedGuest);
  state.preflightSeq += 1;
  clearTimeout(state.preflightTimer);
  state.preflightTimer = null;

  state.view = "select";
  showView("select");
  renderSelect();
  window.scrollTo({ top: 0, behavior: "auto" });

  await refreshProbesQuiet();
  if (state.view !== "select") return;

  if (keepSelection && state.selectedGuest) {
    const fresh = ((state.sides.source.probe && state.sides.source.probe.guests) || [])
      .find((guest) => guest.type === state.selectedGuest.type && guest.vmid === state.selectedGuest.vmid);
    if (fresh) state.selectedGuest = fresh;
  } else if (!state.selectedGuest) {
    state.targetNode = defaultTargetNodeFromProbe();
  }

  if (keepSelection && state.selectedGuest) {
    schedulePreflight(0);
  } else {
    state.preflightLoading = false;
    renderSelect();
  }
}

/* --------------------------------------------------------------------------
   Event wiring and start
   -------------------------------------------------------------------------- */

function bindEvents() {
  for (const side of ["source", "target"]) {
    const h = dom.hosts[side];
    h.form.addEventListener("submit", (event) => {
      event.preventDefault();
      connectSide(side);
    });
    hostFields(side, "auth_type").forEach((radio) => {
      radio.addEventListener("change", () => toggleAuthGroups(side));
    });
    hostField(side, "allow_self_signed").addEventListener("change", () => {
      h.selfsignedRow.classList.remove("is-highlighted");
    });
    h.form.addEventListener("input", () => {
      if (!state.sides[side].loading && !h.error.hidden) clearSideError(side);
    });
    h.edit.addEventListener("click", () => editSide(side));
  }

  dom.btnToSelect.addEventListener("click", goToSelect);
  dom.editConnections.addEventListener("click", goToConnect);

  dom.guestSearch.addEventListener("input", () => {
    state.guestQuery = dom.guestSearch.value;
    renderGuestList();
  });

  dom.targetNode.addEventListener("change", () => {
    state.targetNode = dom.targetNode.value;
    state.preflight = null;
    state.preflightError = null;
    state.targetStorage = "";
    state.targetBridge = "";
    schedulePreflight(0);
  });

  dom.targetVmid.addEventListener("input", () => {
    state.targetVmid = dom.targetVmid.value.trim();
    schedulePreflight(300);
  });

  dom.useSuggested.addEventListener("click", () => {
    if (state.preflight && state.preflight.suggested_vmid) {
      state.targetVmid = String(state.preflight.suggested_vmid);
      schedulePreflight(0);
    }
  });

  dom.targetStorage.addEventListener("change", () => {
    state.targetStorage = dom.targetStorage.value;
    schedulePreflight(0);
  });

  dom.targetBridge.addEventListener("change", () => {
    state.targetBridge = dom.targetBridge.value;
    schedulePreflight(0);
  });

  dom.startAfter.addEventListener("change", () => {
    state.startAfter = dom.startAfter.checked;
    schedulePreflight(0);
  });

  dom.deleteSource.addEventListener("change", () => {
    state.deleteSource = dom.deleteSource.checked;
    schedulePreflight(0);
  });

  dom.removeRootOnly.addEventListener("change", () => {
    state.removeRootOnly = dom.removeRootOnly.checked;
    schedulePreflight(0);
  });

  dom.restoreUsername.addEventListener("input", () => {
    state.targetRestoreUsername = dom.restoreUsername.value;
    if (state.removeRootOnly) schedulePreflight(350);
  });

  dom.restorePassword.addEventListener("input", () => {
    state.targetRestorePassword = dom.restorePassword.value;
  });

  // Wait for blur or Enter before the target login, so partial passwords are not sent.
  dom.restorePassword.addEventListener("change", () => {
    state.targetRestorePassword = dom.restorePassword.value;
    if (state.removeRootOnly) schedulePreflight(0);
  });

  dom.openConfirm.addEventListener("click", openConfirmModal);
  dom.modalCancel.addEventListener("click", () => closeModal());
  dom.modalConfirm.addEventListener("click", submitMove);
  dom.modal.addEventListener("click", (event) => {
    if (event.target === dom.modal && !state.submitting) closeModal();
  });

  document.addEventListener("keydown", (event) => {
    if (!state.modalOpen) return;
    if (event.key === "Escape") {
      if (!state.submitting) {
        event.preventDefault();
        closeModal();
      }
      return;
    }
    if (event.key === "Tab") {
      const focusable = qsa(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        dom.modalBox
      );
      if (!focusable.length) {
        event.preventDefault();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      const outside = !dom.modalBox.contains(active);
      if (event.shiftKey && (active === first || outside)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (active === last || outside)) {
        event.preventDefault();
        first.focus();
      }
    }
  });

  dom.errorBack.addEventListener("click", () => returnToSelect(true));
  dom.moveAnother.addEventListener("click", () => returnToSelect(false));
  dom.successSetup.addEventListener("click", () => returnToSelect(true));
}

function init() {
  for (const side of ["source", "target"]) {
    toggleAuthGroups(side);
    renderSide(side);
  }
  bindEvents();
  renderConnectFooter();
  updateJourney();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
