"use strict";

const byID = (id) => document.getElementById(id);
const state = {
  authenticated: false, view: "sites", page: 1, total: 0, generation: 0,
  site: null, rule: null, group: null, deletion: null, loggingOut: false,
  hasMoreEvents: false, eventDetailRequest: 0,
};
const pending = new Set();
const pageSize = 25;
const siteForm = byID("site-form");
const ruleForm = byID("rule-form");
const groupForm = byID("group-form");
const deleteForm = byID("delete-form");
const blockPageForm = byID("block-page-form");
const blockPageDialog = byID("block-page-dialog");
const policyForm = byID("access-policy-form");
const policyDialog = byID("access-policy-dialog");
let policySettings, policySite;
const dialogs = [...document.querySelectorAll("dialog")];
const fieldNames = {src_ip: "源 IP", host: "域名", uri: "访问路径"};
const operators = {
  eq: "等于", match: "模糊匹配", cidr: "属于 CIDR", in: "属于 IP 组",
  has: "包含", prefix: "前缀", re: "正则表达式",
};
const views = {
  sites: {title: "站点", path: "/api/Website", headers: ["域名 / 入口", "回源地址", "证书与校验", "操作"]},
  rules: {title: "防护规则", path: "/api/PolicyRule", headers: ["规则", "匹配条件", "处理方式", "操作"]},
  groups: {title: "IP 组", path: "/api/IPGroup", headers: ["名称 / ID", "成员数", "类型", "操作"]},
  events: {title: "防护事件", path: "/api/NativeLogs", headers: ["时间", "源 IP", "站点 / 路径", "结果", "规则", "操作"]},
};
const eventDate = new Intl.DateTimeFormat("zh-CN", {dateStyle: "short", timeStyle: "medium", hour12: false});

class APIError extends Error {
  constructor(message, status, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function node(tag, text = "", className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  return element;
}

function button(text, handler, className = "") {
  const element = node("button", text, className);
  element.type = "button";
  element.addEventListener("click", handler);
  return element;
}

function showNotice(message, target = byID("notice")) {
  target.textContent = message;
  target.hidden = !message;
}

function setBusy(form, busy) {
  form.setAttribute("aria-busy", String(busy));
  for (const element of form.querySelectorAll("button")) element.disabled = busy;
}

function api(path, options) {
  if (state.loggingOut && path !== "/api/Logout") {
    return Promise.reject(new APIError("正在退出登录。", 0));
  }
  const request = performRequest(path, options);
  pending.add(request);
  return request.finally(() => pending.delete(request));
}

async function performRequest(path, {method = "GET", body, headers = {}, handleSession = true} = {}) {
  let response;
  try {
    response = await fetch(path, {
      method, credentials: "same-origin", mode: "same-origin", cache: "no-store",
      signal: AbortSignal.timeout(15000),
      headers: {...headers, ...(body !== undefined ? {"Content-Type": "application/json"} : {})},
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new APIError("无法连接管理服务。", 0);
  }

  const record = await response.json().catch(() => null);
  if (!response.ok || !record || record.err) {
    if (response.status === 401 && handleSession && state.authenticated) {
      showLogin("会话已过期，请重新登录。");
    }
    const retryAfter = response.headers.get("Retry-After");
    const message = response.status === 429
      ? (retryAfter ? "尝试过于频繁，请在 " + retryAfter + " 秒后重试。" : "尝试过于频繁，请稍后重试。")
      : record?.msg || "管理服务请求失败（HTTP " + response.status + "）。";
    throw new APIError(message, response.status, record?.err);
  }
  return record.data;
}

function clearSetup() {
  byID("setup-form").reset();
  byID("setup-secret").value = "";
  byID("setup-result").hidden = true;
}

function showLogin(message = "", focus = true) {
  state.authenticated = false;
  state.generation++;
  byID("workspace").hidden = true;
  byID("table-body").replaceChildren();
  byID("logs-link").hidden = true;
  byID("logs-link").removeAttribute("href");
  document.querySelector("[data-view=events]").hidden = true;
  byID("block-page-open").hidden = true;
  byID("access-policy-open").hidden = true;
  policySettings = null;
  byID("event-detail").replaceChildren();
  state.eventDetailRequest++;
  byID("logout").hidden = true;
  byID("initial-state").hidden = true;
  byID("signin").hidden = false;
  clearSetup();
  byID("setup").open = false;
  byID("login-form").reset();
  for (const dialog of dialogs) if (dialog.open) dialog.close();
  for (const form of [siteForm, ruleForm, groupForm, deleteForm, blockPageForm]) form.reset();
  byID("conditions").replaceChildren();
  state.site = null;
  state.rule = null;
  state.group = null;
  state.deletion = null;
  showNotice(message);
  if (focus) byID("signin-title").focus();
}

function showWorkspace() {
  clearSetup();
  byID("setup").open = false;
  state.authenticated = true;
  byID("signin").hidden = true;
  byID("initial-state").hidden = true;
  byID("workspace").hidden = false;
  byID("logout").hidden = false;
  showNotice("");
  selectView("sites");
  api("/api/Console").then((config) => {
    if (!state.authenticated || !config) return;
    document.querySelector("[data-view=events]").hidden = !config.native_logs_enabled;
    byID("block-page-open").hidden = !config.block_page_enabled;
    byID("access-policy-open").hidden = !config.access_policy_enabled;
    if (!config.logs_url) return;
    try {
      const url = new URL(config.logs_url);
      if (url.protocol !== "https:" || url.username || url.password) return;
      const logs = byID("logs-link");
      logs.href = url.href;
      logs.hidden = false;
    } catch {
      // A malformed operator setting leaves navigation to Grafana hidden.
    }
  }).catch(() => {});
}

function renderBlockPage(page) {
  blockPageForm.elements.title.value = page.title;
  blockPageForm.elements.message.value = page.message;
  byID("block-page-status").textContent = page.enabled
    ? "所有站点的雷池拦截已使用自定义提示。"
    : "正在使用雷池默认拦截页。保存后将应用到所有站点。";
  byID("block-page-reset").disabled = !page.enabled;
}

async function updateBlockPage(method, body) {
  const errorBox = blockPageForm.querySelector("[data-error]");
  const inputs = blockPageForm.querySelectorAll("input,textarea");
  showNotice("", errorBox);
  setBusy(blockPageForm, true);
  for (const field of inputs) field.disabled = true;
  let settings;
  try {
    settings = await api("/api/BlockPage", {method, body});
  } catch (error) {
    if (blockPageDialog.open) {
      showNotice(error.message, errorBox);
      if (method === "GET") byID("block-page-status").textContent = "";
    }
  } finally {
    setBusy(blockPageForm, false);
    if (settings && blockPageDialog.open) renderBlockPage(settings);
    const allowEdit = Boolean(settings) || method !== "GET";
    for (const field of blockPageForm.querySelectorAll("input,textarea,[type=submit]")) {
      field.disabled = !allowEdit;
    }
    if (!allowEdit) byID("block-page-reset").disabled = true;
  }
}

byID("block-page-open").addEventListener("click", () => {
  if (blockPageForm.getAttribute("aria-busy") === "true") return;
  blockPageForm.reset();
  byID("block-page-status").textContent = "正在读取拦截页设置…";
  blockPageDialog.showModal();
  updateBlockPage("GET");
});

blockPageForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (blockPageForm.getAttribute("aria-busy") === "true") return;
  updateBlockPage("PUT", {
    title: blockPageForm.elements.title.value,
    message: blockPageForm.elements.message.value,
  });
});

byID("block-page-reset").addEventListener("click", () => updateBlockPage("DELETE"));

const policyFields = policyForm.elements;
const policyStatus = byID("access-policy-status");
const policyError = policyForm.querySelector("[data-error]");
const policyList = (value) => [...new Set(value.split(/[\s,，]+/).filter(Boolean))];

function setGeoFields(site) {
  policySite = site;
  const region = policySettings.geo?.[site];
  policyFields.geo_mode.value = region?.mode || "";
  policyFields.geo_enforce.value = String(Boolean(region?.enforce));
  policyFields.countries.value = (region?.countries || []).join(", ");
}

function saveGeoFields() {
  if (!policySite) return;
  if (!policyFields.geo_mode.value) {
    delete policySettings.geo[policySite];
    return;
  }
  policySettings.geo[policySite] = {
    mode: policyFields.geo_mode.value,
    countries: policyList(policyFields.countries.value.toUpperCase()),
    enforce: policyFields.geo_enforce.value === "true",
  };
}

policyFields.site.addEventListener("change", () => {
  saveGeoFields();
  setGeoFields(policyFields.site.value);
});

async function policySites() {
  const sites = [];
  for (let page = 1; ; page++) {
    const response = await api("/api/Website?" + new URLSearchParams({page, page_size: 100}));
    const rows = response?.data || [];
    sites.push(...rows);
    if (!rows.length || sites.length >= response.total) return sites;
  }
}

async function refreshPolicyBans() {
  const bans = await api("/api/AccessPolicy/Bans");
  if (!policyDialog.open) return;
  const items = (bans || []).map(({site, ip, expires, reason, observed}) => {
    const row = node("li");
    const scope = site === "*" ? "全部站点" : "站点 " + site;
    row.append(node("span", ip + " · " + scope + " · " +
      eventDate.format(new Date(expires * 1000)) + " · " + (observed ? "观察 " : "") + reason + " "));
    row.append(button("解除", async (event) => {
      const control = event.currentTarget;
      control.disabled = true;
      try {
        await api("/api/AccessPolicy/Bans", {method: "DELETE", body: {site, ip}});
        await refreshPolicyBans();
      } catch (error) {
        showNotice(error.message, policyError);
      } finally {
        control.disabled = false;
      }
    }, "row-action"));
    return row;
  });
  byID("access-policy-bans").replaceChildren(...(items.length ? items : [node("li", "暂无封禁记录")]));
}

byID("access-policy-open").addEventListener("click", async () => {
  policySettings = null;
  byID("access-policy-settings").hidden = true;
  byID("access-policy-save").hidden = true;
  showNotice("", policyError);
  policyStatus.textContent = "正在读取访问策略…";
  policyDialog.showModal();
  setBusy(policyForm, true);
  try {
    const [config, sites] = await Promise.all([api("/api/AccessPolicy"), policySites()]);
    if (!policyDialog.open) return;
    policySettings = {...config, geo: config.geo || {}};
    policyFields.site.replaceChildren(...sites.map((site) => {
      const option = node("option", (site.server_names || []).join(", ") + " · " + (site.ports || []).join(", "));
      option.value = site.id;
      return option;
    }));
    setGeoFields(policyFields.site.value);
    const auto = config.auto_ban;
    policyFields.auto_mode.value = auto.mode;
    policyFields.scope.value = auto.scope;
    policyFields.threshold.value = auto.threshold;
    policyFields.window.value = auto.window_seconds;
    policyFields.duration.value = auto.ban_seconds;
    policyFields.count_detect.checked = (auto.count_streams || []).includes("detect");
    policyFields.count_rule.checked = (auto.count_streams || []).includes("rule");
    policyFields.trigger_rules.value = (auto.trigger_rules || []).join("\n");
    policyFields.exempt.value = (config.exempt_cidrs || []).join("\n");
    byID("access-policy-settings").hidden = false;
    byID("access-policy-save").hidden = false;
    policyStatus.textContent = "";
    await refreshPolicyBans();
  } catch (error) {
    policyStatus.textContent = "";
    if (policyDialog.open) showNotice(error.message, policyError);
  } finally {
    setBusy(policyForm, false);
  }
});

policyForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!policySettings || policyForm.getAttribute("aria-busy") === "true") return;
  saveGeoFields();
  const body = {
    geo: policySettings.geo,
    exempt_cidrs: policyList(policyFields.exempt.value),
    auto_ban: {
      mode: policyFields.auto_mode.value, scope: policyFields.scope.value,
      threshold: Number(policyFields.threshold.value),
      window_seconds: Number(policyFields.window.value),
      ban_seconds: Number(policyFields.duration.value),
      count_streams: ["detect", "rule"].filter((stream) => policyFields["count_" + stream].checked),
      trigger_rules: [...new Set(policyFields.trigger_rules.value.split("\n").map((item) => item.trim()).filter(Boolean))],
    },
  };
  showNotice("", policyError);
  setBusy(policyForm, true);
  try {
    policySettings = await api("/api/AccessPolicy", {method: "PUT", body});
    policyStatus.textContent = "访问策略已保存。";
    await refreshPolicyBans();
  } catch (error) {
    if (policyDialog.open) showNotice(error.message, policyError);
  } finally {
    setBusy(policyForm, false);
  }
});

byID("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (form.getAttribute("aria-busy") === "true") return;
  setBusy(form, true);
  showNotice("");
  try {
    await api("/api/Login", {
      method: "POST", body: {passcode: form.elements.passcode.value, timestamp: Date.now()},
      handleSession: false,
    });
    form.reset();
    showWorkspace();
  } catch (error) {
    showNotice(error.status === 401 ? "验证码不正确或已使用。请等下一组验证码再试。" : error.message);
    form.elements.passcode.select();
  } finally {
    setBusy(form, false);
  }
});

byID("setup-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (form.getAttribute("aria-busy") === "true") return;
  const token = form.elements.token.value.trim();
  clearSetup();
  if (!token) {
    showNotice("输入初始化令牌。");
    return;
  }
  setBusy(form, true);
  showNotice("");
  try {
    const result = await api("/api/OTPUrl", {
      headers: {"X-Bootstrap-Token": token}, handleSession: false,
    });
    if (!result?.url) {
      showNotice("管理员已经绑定验证器，请直接登录。");
      return;
    }
    const url = new URL(result.url);
    const secret = url.searchParams.get("secret");
    if (url.protocol !== "otpauth:" || url.hostname !== "totp" || !/^[A-Z2-7]+=*$/i.test(secret || "")) {
      throw new Error("管理服务没有返回有效的验证器密钥。");
    }
    if (state.authenticated || !byID("setup").open) return;
    byID("setup-secret").value = secret;
    byID("setup-result").hidden = false;
    byID("setup-secret").focus();
    byID("setup-secret").select();
  } catch (error) {
    showNotice(error.status === 401 ? "初始化令牌不正确。" : error.message);
  } finally {
    setBusy(form, false);
  }
});

byID("setup").addEventListener("toggle", (event) => {
  if (!event.currentTarget.open) clearSetup();
});
window.addEventListener("pagehide", clearSetup);

byID("logout").addEventListener("click", async (event) => {
  const control = event.currentTarget;
  control.disabled = true;
  state.loggingOut = true;
  try {
    // Authenticated GETs may refresh the session cookie. Drain those
    // responses before issuing logout so one cannot restore the old session.
    await Promise.allSettled([...pending]);
    await api("/api/Logout", {method: "POST"});
    showLogin();
  } catch (error) {
    showNotice(error.message);
  } finally {
    state.loggingOut = false;
    control.disabled = false;
  }
});

function selectView(view) {
  state.view = view;
  state.page = 1;
  for (const control of document.querySelectorAll("[data-view]")) {
    if (control.dataset.view === view) control.setAttribute("aria-current", "page");
    else control.removeAttribute("aria-current");
  }
  const title = views[view].title;
  byID("resource-title").textContent = title;
  byID("resource-title").focus();
  byID("table-frame").setAttribute("aria-label", title + "列表");
  byID("create").hidden = view === "events";
  byID("event-filters").hidden = view !== "events";
  byID("create").textContent = view === "groups" ? "添加 IP 组" : "添加" + title;
  const row = node("tr");
  for (const header of views[view].headers) {
    const cell = node("th", header);
    cell.scope = "col";
    row.append(cell);
  }
  byID("table-head").replaceChildren(row);
  loadPage();
}

for (const control of document.querySelectorAll("[data-view]")) {
  control.addEventListener("click", () => selectView(control.dataset.view));
}

function emptyRow(message) {
  const row = node("tr");
  const cell = node("td", message, "muted");
  cell.colSpan = views[state.view].headers.length;
  row.append(cell);
  return row;
}

async function loadPage() {
  if (!state.authenticated) return;
  const generation = ++state.generation;
  const {view, page} = state;
  const status = byID("resource-status");
  const frame = byID("table-frame");
  frame.setAttribute("aria-busy", "true");
  byID("refresh").disabled = true;
  byID("create").disabled = true;
  byID("previous").disabled = true;
  byID("next").disabled = true;
  byID("page-label").textContent = "";
  byID("table-body").replaceChildren(emptyRow("正在加载…"));
  status.textContent = " ";
  showNotice("");
  try {
    const query = new URLSearchParams({page, page_size: pageSize});
    if (view === "events") {
      query.set("stream", byID("event-stream").value);
      query.set("hours", byID("event-hours").value);
    }
    const list = await api(views[view].path + "?" + query);
    if (state.generation !== generation) return;
    const rows = Array.isArray(list?.data) ? list.data : [];
    if (view === "events") {
      state.hasMoreEvents = Boolean(list?.has_more) && page < 100;
      const events = rows.map((event) => eventRow(event, query.get("stream")));
      byID("table-body").replaceChildren(...(events.length ? events : [emptyRow("这段时间没有防护事件")]));
      status.textContent = "本页 " + rows.length + " 条";
      byID("page-label").textContent = "第 " + page + " 页";
      byID("previous").disabled = page <= 1;
      byID("next").disabled = !state.hasMoreEvents;
      return;
    }
    state.total = Number(list?.total) || 0;
    const lastPage = Math.max(1, Math.ceil(state.total / pageSize));
    if (page > lastPage) {
      state.page = lastPage;
      await loadPage();
      return;
    }
    const any = rows.map({sites: siteRow, rules: ruleRow, groups: groupRow}[view]);
    byID("table-body").replaceChildren(...(any.length ? any : [emptyRow("暂无" + views[view].title)]));
    status.textContent = "共 " + state.total + " 条";
    byID("page-label").textContent = page + " / " + lastPage;
    byID("previous").disabled = page <= 1;
    byID("next").disabled = page >= lastPage;
  } catch (error) {
    if (state.generation !== generation) return;
    status.textContent = "加载失败";
    byID("table-body").replaceChildren(emptyRow("暂时无法读取，请刷新重试。"));
    showNotice(error.message);
  } finally {
    if (state.generation === generation) {
      byID("refresh").disabled = false;
      byID("create").disabled = false;
      frame.setAttribute("aria-busy", "false");
    }
  }
}

byID("refresh").addEventListener("click", loadPage);
byID("previous").addEventListener("click", () => {
  if (state.page > 1) state.page--;
  loadPage();
});
byID("next").addEventListener("click", () => {
  if (state.view === "events" ? state.hasMoreEvents : state.page < Math.ceil(state.total / pageSize)) state.page++;
  loadPage();
});
byID("create").addEventListener("click", () => ({sites: openSite, rules: openRule, groups: openGroup}[state.view])());
for (const filter of [byID("event-stream"), byID("event-hours")]) {
  filter.addEventListener("change", () => {
    state.page = 1;
    loadPage();
  });
}

const last = (values) => Array.isArray(values) && values.length ? values[values.length - 1] : "";
const updateLast = (values, value) => Array.isArray(values) ? [...values.slice(0, -1), value] : [value];

function siteRow(site) {
  const row = node("tr");
  const tls = Boolean(site.cert_filename && site.key_filename);
  const name = last(site.server_names) || "默认站点";
  const identity = node("td", name);
  identity.append(node("span", (tls ? "HTTPS" : "HTTP") + " · " + (last(site.ports) || "—"), "detail"));
  if (site.comment) identity.append(node("span", site.comment, "detail"));
  const upstream = node("td", last(site.upstreams) || "—", "mono");
  const certificate = node("td", site.cert_filename || "无入口证书", "mono");
  if (site.upstream_tls_verify) certificate.append(node("span", "校验回源证书", "detail"));
  if (site.upstream_tls_server_name) certificate.append(node("span", "SNI " + site.upstream_tls_server_name, "detail"));
  const actionCell = node("td");
  const actions = node("div", "", "actions");
  actions.append(
    button("编辑", () => openSite(site), "row-action"),
    button("删除", () => openDelete("sites", site.id, name + ":" + last(site.ports)), "row-action row-danger"),
  );
  actionCell.append(actions);
  row.append(identity, upstream, certificate, actionCell);
  return row;
}

function ruleRow(rule) {
  const row = node("tr");
  const label = rule.comment || "规则 #" + rule.id;
  const identity = node("td", label);
  identity.append(node("span", rule.priority != null ? "优先级 " + rule.priority : "默认优先级", "detail"));
  const matching = node("td", "", "rule-detail");
  for (const entry of Array.isArray(rule.pattern) ? rule.pattern : []) {
    const name = fieldNames[entry.k] || entry.k;
    const op = operators[entry.op] || entry.op;
    matching.append(node("span", name + " · " + op + " · " + entry.v, "detail mono"));
  }
  const handling = node("td", rule.action === 0 ? "放行" : rule.action === 1 ? "拦截" : String(rule.action));
  handling.append(node("span", rule.is_enabled ? "已启用" : "已停用", "detail"));
  const actionCell = node("td");
  const actions = node("div", "", "actions");
  actions.append(
    button("编辑", () => openRule(rule), "row-action"),
    button(rule.is_enabled ? "停用" : "启用", (event) => toggleRule(rule, event.currentTarget), "row-action"),
    button("删除", () => openDelete("rules", rule.id, label), "row-action row-danger"),
  );
  actionCell.append(actions);
  row.append(identity, matching, handling, actionCell);
  return row;
}

function groupRow(group) {
  const row = node("tr");
  const name = group.comment || "IP 组 #" + group.id;
  const identity = node("td", name);
  identity.append(node("span", "ID " + group.id, "detail"));
  const members = node("td", group.member_count == null ? "—" : String(group.member_count));
  const type = node("td", group.builtin ? "内置，只读" : group.editable ? "自定义" : "外部管理，只读");
  const actionCell = node("td");
  const actions = node("div", "", "actions");
  actions.append(button(group.editable ? "编辑" : "查看", (event) => openGroup(group, event.currentTarget), "row-action"));
  if (group.editable) {
    actions.append(button("删除", () => openDelete("groups", group.id, name), "row-action row-danger"));
  }
  actionCell.append(actions);
  row.append(identity, members, type, actionCell);
  return row;
}

function eventTime(value) {
  const date = new Date(value);
  return value && Number.isFinite(date.getTime()) ? eventDate.format(date) : "—";
}

function eventAction(value) {
  const labels = {0: "放行", 1: "拦截"};
  return labels[value] ?? (value < 0 ? "—" : "动作 " + value);
}

function eventRow(event, stream) {
  const row = node("tr");
  const time = node("td", eventTime(event.time), "mono");
  const source = node("td", event.src_ip || "—", "mono");
  const site = node("td", event.host || event.site_uuid || "—");
  const endpoint = event.dst_port > 0 ? "端口 " + event.dst_port : "";
  if (endpoint || event.path) site.append(node("span", [endpoint, event.path].filter(Boolean).join(" · "), "detail mono"));
  const action = node("td", eventAction(event.action));
  const rule = node("td", event.rule_id || event.policy_name || "—");
  if (event.policy_rule_id > 0) rule.append(node("span", "策略 " + event.policy_rule_id, "detail"));
  const controls = node("td");
  controls.append(button("查看", () => showEventDetail(event, stream), "row-action"));
  row.append(time, source, site, action, rule, controls);
  return row;
}

async function showEventDetail(event, stream) {
  const request = ++state.eventDetailRequest;
  const dialog = byID("event-dialog");
  const details = byID("event-detail");
  const status = byID("event-detail-state");
  const addDetail = (label, value) => details.append(node("dt", label), node("dd", value || "—"));
  details.replaceChildren();
  addDetail("事件编号", event.event_id);
  addDetail("时间", eventTime(event.time));
  addDetail("源 IP", event.src_ip);
  addDetail("站点", event.host || event.site_uuid);
  addDetail("路径", event.path);
  addDetail("结果", eventAction(event.action));
  addDetail("规则", event.rule_id || event.policy_name);
  status.textContent = event.event_id ? "正在读取明细…" : "这条事件没有可用的明细。";
  dialog.showModal();
  if (!event.event_id) return;
  try {
    const query = new URLSearchParams({stream, event_id: event.event_id});
    const detail = await api("/api/NativeLogs/Detail?" + query);
    if (state.eventDetailRequest !== request || !dialog.open) return;
    addDetail("请求方法", detail.method);
    addDetail("HTTP 状态码", detail.status_code || "");
    addDetail("源端口", detail.src_port || "");
    addDetail("目标 IP", detail.dst_ip);
    status.textContent = "";
  } catch (error) {
    if (state.eventDetailRequest === request && dialog.open) status.textContent = error.message;
  }
}

function open(form, dialog) {
  showNotice("", form.querySelector("[data-error]"));
  dialog.showModal();
}

function openSite(site = null) {
  state.site = site;
  siteForm.reset();
  byID("site-title").textContent = site ? "编辑站点" : "添加站点";
  const e = siteForm.elements;
  e.server.value = last(site?.server_names);
  e.port.value = last(site?.ports);
  e.upstream.value = last(site?.upstreams);
  e.comment.value = site?.comment ?? "";
  e.certificate.value = site?.cert_filename ?? "";
  e.key.value = site?.key_filename ?? "";
  e.sni.value = site?.upstream_tls_server_name ?? "";
  e.verify.checked = Boolean(site?.upstream_tls_verify);
  e.ca.value = site?.upstream_tls_ca_filename ?? "";
  e.depth.value = site?.upstream_tls_verify_depth ?? "";
  e.direct.checked = Boolean(site?.direct_origin_proxy);
  updateVerificationFields();
  open(siteForm, byID("site-dialog"));
}

function updateVerificationFields() {
  const fields = siteForm.elements;
  fields.sni.required = fields.verify.checked;
  fields.ca.disabled = !fields.verify.checked;
  fields.depth.disabled = !fields.verify.checked;
}
siteForm.elements.verify.addEventListener("change", updateVerificationFields);

siteForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const e = siteForm.elements;
  const site = state.site;
  const certificate = e.certificate.value.trim();
  const key = e.key.value.trim();
  if (Boolean(certificate) !== Boolean(key)) {
    showNotice("入口证书和私钥文件名必须成对填写。", siteForm.querySelector("[data-error]"));
    (certificate ? e.key : e.certificate).focus();
    return;
  }
  const body = {
    ...(site ? {id: site.id} : {}),
    server_names: updateLast(site?.server_names, e.server.value.trim()),
    ports: updateLast(site?.ports, e.port.value),
    upstreams: updateLast(site?.upstreams, e.upstream.value.trim()),
    comment: e.comment.value.trim(),
    cert_filename: certificate,
    key_filename: key,
    upstream_tls_server_name: e.sni.value.trim(),
    upstream_tls_verify: e.verify.checked,
    upstream_tls_ca_filename: e.verify.checked ? e.ca.value.trim() : "",
    direct_origin_proxy: e.direct.checked,
  };
  if (e.verify.checked && e.depth.value !== "") body.upstream_tls_verify_depth = Number(e.depth.value);
  else if (site?.upstream_tls_verify_depth != null) body.upstream_tls_verify_depth = 0;
  save(siteForm, "/api/Website", site ? "PUT" : "POST", body);
});

function optionList(select, names, current) {
  select.replaceChildren(...Object.entries(names).map(([value, label]) => {
    const option = node("option", label);
    option.value = value;
    return option;
  }));
  if (current in names) select.value = current;
}

function conditionLabel(text, control, className = "") {
  const label = node("label", text, className);
  label.append(control);
  return label;
}

function addCondition(initial = {}, focus = false) {
  const row = node("div", "", "condition");
  const field = node("select");
  const operator = node("select");
  const value = node("input");
  field.dataset.conditionField = "";
  operator.dataset.conditionOperator = "";
  value.dataset.conditionValue = "";
  value.spellcheck = false;
  value.required = true;
  value.value = initial.v ?? "";
  optionList(field, fieldNames, initial.k || "src_ip");
  const refreshOperators = (preferred) => {
    const keys = field.value === "src_ip" ? ["eq", "cidr", "in"] : ["eq", "match", "has", "prefix", "re"];
    if (preferred && preferred in operators && !keys.includes(preferred)) keys.unshift(preferred);
    optionList(operator, Object.fromEntries(keys.map((key) => [key, operators[key]])), preferred);
    value.placeholder = operator.value === "in" ? "IP 组 ID" : "";
  };
  refreshOperators(initial.op);
  field.addEventListener("change", () => refreshOperators(""));
  operator.addEventListener("change", () => { value.placeholder = operator.value === "in" ? "IP 组 ID" : ""; });
  const remove = button("移除", () => {
    row.remove();
    updateRemoveButtons();
    byID("add-condition").focus();
  }, "row-action");
  remove.dataset.remove = "";
  row.append(conditionLabel("字段", field), conditionLabel("运算符", operator), conditionLabel("值", value, "condition-value"), remove);
  byID("conditions").append(row);
  updateRemoveButtons();
  if (focus) field.focus();
}

function updateRemoveButtons() {
  const controls = [...byID("conditions").querySelectorAll("[data-remove]")];
  for (const control of controls) control.disabled = controls.length === 1;
}

function openRule(rule = null) {
  state.rule = rule;
  ruleForm.reset();
  byID("conditions").replaceChildren();
  byID("rule-title").textContent = rule ? "编辑防护规则" : "添加防护规则";
  byID("rule-save").textContent = rule ? "保存规则" : "保存并启用";
  ruleForm.elements.comment.value = rule?.comment ?? "";
  ruleForm.elements.action.value = String(rule?.action ?? 1);
  for (const entry of rule?.pattern?.length ? rule.pattern : [{}]) addCondition(entry);
  open(ruleForm, byID("rule-dialog"));
}
byID("add-condition").addEventListener("click", () => addCondition({}, true));

ruleForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const rule = state.rule;
  const pattern = [...byID("conditions").children].map((row) => ({
    k: row.querySelector("[data-condition-field]").value,
    op: row.querySelector("[data-condition-operator]").value,
    v: row.querySelector("[data-condition-value]").value.trim(),
  }));
  if (!pattern.length || pattern.some((item) => !item.v || (item.op === "in" && !/^[1-9][0-9]*$/.test(item.v)))) {
    showNotice("每个条件都需要填写值，IP 组 ID 必须是正整数。", ruleForm.querySelector("[data-error]"));
    return;
  }
  save(ruleForm, "/api/PolicyRule", rule ? "PUT" : "POST", {
    ...(rule ? {id: rule.id} : {}),
    comment: ruleForm.elements.comment.value.trim(),
    action: Number(ruleForm.elements.action.value),
    is_enabled: rule ? Boolean(rule.is_enabled) : true,
    pattern,
  });
});

async function toggleRule(rule, control) {
  control.disabled = true;
  try {
    await api("/api/SwitchPolicyRule", {method: "PUT", body: {ids: [rule.id], is_enabled: !rule.is_enabled}});
    await loadPage();
  } catch (error) {
    if (state.authenticated) showNotice(error.message);
  } finally {
    control.disabled = false;
  }
}

async function openGroup(group = null, control = null) {
  if (control) control.disabled = true;
  const generation = state.generation;
  try {
    const detail = group ? await api("/api/IPGroup/" + encodeURIComponent(String(group.id))) : null;
    if (!state.authenticated || state.generation !== generation) return;
    state.group = detail;
    groupForm.reset();
    const readOnly = detail && !detail.editable;
    const fields = groupForm.elements;
    fields.comment.readOnly = fields.entries.readOnly = Boolean(readOnly);
    groupForm.querySelector("[type=submit]").hidden = Boolean(readOnly);
    groupForm.querySelector("[data-close]").textContent = readOnly ? "关闭" : "取消";
    byID("group-title").textContent = readOnly ? "查看 IP 组" : detail ? "编辑 IP 组" : "添加 IP 组";
    byID("group-hint").textContent = readOnly ? "内置或外部管理的 IP 组只读。" : "每行填写一个 IP 地址或 CIDR，可用 # 注释。";
    fields.comment.value = detail?.comment ?? "";
    fields.entries.value = (detail?.entries ?? []).join("\n");
    if (control) control.disabled = false;
    open(groupForm, byID("group-dialog"));
  } catch (error) {
    if (state.authenticated) showNotice(error.message);
  } finally {
    if (control) control.disabled = false;
  }
}

groupForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const group = state.group;
  if (group && !group.editable) return;
  save(groupForm, "/api/IPGroup", group ? "PUT" : "POST", {
    ...(group ? {id: group.id} : {}),
    comment: groupForm.elements.comment.value.trim(),
    entries: groupForm.elements.entries.value.split(/\r?\n/),
  });
});

function openDelete(view, id, label) {
  state.deletion = {view, id};
  const messages = {
    sites: "删除站点「" + label + "」会撤销该入口的转发配置。",
    rules: "删除规则「" + label + "」会停止应用该规则。",
    groups: "确认删除 IP 组「" + label + "」？被规则引用的组无法删除。",
  };
  byID("delete-description").textContent = messages[view];
  open(deleteForm, byID("delete-dialog"));
}
deleteForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const {view, id} = state.deletion;
  save(deleteForm, views[view].path, "DELETE", view === "groups" ? {id} : {ids: [id]});
});

async function save(form, path, method, body) {
  if (form.getAttribute("aria-busy") === "true") return;
  const errorBox = form.querySelector("[data-error]");
  showNotice("", errorBox);
  setBusy(form, true);
  try {
    await api(path, {method, body});
    form.closest("dialog").close();
    await loadPage();
    byID("resource-title").focus();
  } catch (error) {
    if (state.authenticated) showNotice(error.message, errorBox);
  } finally {
    setBusy(form, false);
    if (form === ruleForm) updateRemoveButtons();
  }
}

for (const dialog of dialogs) {
  dialog.addEventListener("cancel", (event) => {
    if (dialog.querySelector("form").getAttribute("aria-busy") === "true") event.preventDefault();
  });
  dialog.querySelector("[data-close]").addEventListener("click", () => dialog.close());
}

api("/api/Version").then((version) => {
  byID("version").textContent = version?.version || "";
}).catch(() => {});
api("/api/User", {handleSession: false}).then(showWorkspace).catch((error) => {
  showLogin(error.status === 401 ? "" : error.message, false);
});
