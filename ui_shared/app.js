/*
 * 中文模块说明：CIS 证书助手 Windows 正式版主控逻辑（初始化同步、导航调度、3 个专用弹窗）。
 * 取消独立登录弹层，未登录统一跳转「设置」页完成服务器配置与登录。
 */
(function () {
  "use strict";

  var UI = window.CisAppUI;
  var Views = window.CisAppViews;

  var state = {
    tab: "account",
    subpage: null,
    voucherSeg: "scan",
    busy: false,

    serverHost: "",
    serverPort: 9111,
    serverUrl: "",
    outDir: "",
    insecureTest: false,
    caTrusted: false,
    autoLogin: false,
    hasSavedPassword: false,
    loggedIn: false,
    loginName: "",
    loginPassDraft: "",

    profile: { displayName: "", department: "", matched: false, devices: [], networks: [], templates: [] },
    enroll: {
      device: "",
      network: "",
      template: "",
      protocolRole: "REQ",
      certType: "PERSONAL",
      bundleMode: "USER_AS",
      validityDays: 365,
      requestSn: "APP-" + Date.now().toString(36).toUpperCase(),
      advOpen: false
    },
    voucher: {
      scanInput: "", scanMeta: null, scanResult: null,
      guestToken: "", guestMeta: null, guestCode: "", guestLast4: "", guestP12: false, guestP12Pass: "",
      testToken: "", testMeta: null, testCode: ""
    },
    certFilter: "ACTIVE",
    certTplFilter: "ALL",
    certRoleFilter: "ALL",
    certIdx: 0,
    certs: [],
    selectedCertId: "",
    detailBundleMode: "USER_AS",
    detailKeyPath: "",
    exportTreeUri: "",
    exportDirDesc: "Download/CIS_Certs/",
    renewWipeOld: false,
    renewStep: 0,
    renewResult: "",
    asNet: "",
    asProto: "AS_SM_SM",
    asMode: "DUAL",
    asWithCa: false,
    asResult: null,
    asOutDir: "",
    logFilter: "ALL"
  };

  /* 轻提示 */
  function toast(msg) {
    var host = document.getElementById("toastHost");
    var el = document.createElement("div");
    el.className = "toast-msg";
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(function () { el.remove(); }, 2800);
  }

  /* 关闭弹窗 */
  function closeModal() {
    var bd = document.getElementById("modalBackdrop");
    bd.hidden = true;
    bd.innerHTML = "";
  }

  /* 通用弹窗（标题强制 HTML 转义） */
  function showModal(title, bodyHtml, footHtml) {
    var bd = document.getElementById("modalBackdrop");
    bd.hidden = false;
    bd.innerHTML =
      '<div class="modal-dialog" role="dialog" aria-modal="true">' +
        '<div class="modal-head"><h3 class="modal-title">' + UI.escapeHtml(title) + '</h3><button class="btn-ghost" id="btnCloseM" aria-label="关闭">' + UI.icon("close") + '</button></div>' +
        '<div class="modal-body">' + bodyHtml + '</div>' +
        (footHtml ? '<div class="modal-foot">' + footHtml + '</div>' : "") +
      '</div>';
    document.getElementById("btnCloseM").onclick = closeModal;
    bd.onclick = function (ev) { if (ev.target === bd) closeModal(); };
  }

  /* 引导至设置页完成服务器配置与登录（取代独立登录弹窗） */
  function goSettingsForLogin(msg) {
    state.tab = "settings";
    state.subpage = null;
    if (msg) toast(msg);
    renderApp();
  }

  /* 应用服务端 /api/v1/auto-enroll/profile 预选配置、已启用模板与授权网络 */
  function applyProfile(profResp) {
    var d = (profResp && profResp.data) ? profResp.data : profResp;
    if (!d) return;
    state.profile.displayName = d.display_name || d.login_name || state.loginName;
    state.profile.department = d.department || "";
    state.profile.devices = Array.isArray(d.devices) ? d.devices : [];
    state.profile.networks = Array.isArray(d.networks) ? d.networks : [];
    state.profile.templates = Array.isArray(d.templates) ? d.templates : [];

    var def = d.default_profile || {};
    state.profile.matched = Boolean(def.matched);
    if (def.certificate_type) state.enroll.certType = def.certificate_type;
    if (def.protocol_role) state.enroll.protocolRole = def.protocol_role;
    if (def.template_code) state.enroll.template = def.template_code;
    else if (state.profile.templates.length) state.enroll.template = state.profile.templates[0].template_code;
    if (def.default_validity_days) state.enroll.validityDays = def.default_validity_days;

    var defDev = state.profile.devices.find(function (x) { return x.is_default; }) || state.profile.devices[0];
    if (defDev) {
      state.enroll.device = defDev.device_uuid || "";
      if (defDev.network_code) {
        state.enroll.network = defDev.network_code;
        if (!state.asNet) state.asNet = defDev.network_code;
      }
    } else if (state.profile.networks.length) {
      state.enroll.network = state.profile.networks[0].network_code || "";
      if (!state.asNet) state.asNet = state.enroll.network;
    }
  }

  /* 弹窗 1：HTTPS 私有根 CA 指纹核对与信任安装（Windows 走系统向导，移动端走 App 私有信任库） */
  function openCaInstallModal(info) {
    var mobile = UI.isMobile();
    var guideText = mobile
      ? "点击下方按钮将该根 CA 加入 App 私有信任库（仅用于校验本应用与 CIS 服务器的 HTTPS 连接，无需跳转系统设置）。"
      : "点击下方按钮将打开 Windows 系统证书安装向导，请按指示安装至「当前用户 → 受信任的根证书颁发机构」。";
    var footHtml = mobile
      ? '<button class="btn btn-secondary" id="mCaCancel">取消</button><button class="btn btn-primary" id="mCaGo">信任该根 CA</button>'
      : '<button class="btn btn-secondary" id="mCaCheck">刷新状态</button><button class="btn btn-primary" id="mCaGo">按系统向导安装</button>';
    showModal(
      "安装 HTTPS 私有根 CA 证书",
      '<div class="field-label">请先核对以下根 CA 指纹与管理员公示一致，再执行安装：</div>' +
      '<div class="card">' +
        '<div class="kv-row"><span class="kv-k">颁发者</span><span class="kv-v">' + UI.escapeHtml(info.issuer || info.subject || "-") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">有效期</span><span class="kv-v">' + UI.escapeHtml(info.not_before || "") + ' ~ ' + UI.escapeHtml(info.not_after || "") + '</span></div>' +
        '<div class="field"><span class="field-label">SHA-256 指纹</span><div class="mono" style="font-size:12px;color:var(--accent);word-break:break-all;user-select:text">' + UI.escapeHtml(info.sha256 || "") + '</div></div>' +
      '</div>' +
      '<div class="field-label">' + UI.escapeHtml(guideText) + '</div>',
      footHtml
    );
    var cancelBtn = document.getElementById("mCaCancel");
    if (cancelBtn) cancelBtn.onclick = closeModal;
    document.getElementById("mCaGo").onclick = function () {
      UI.callHost("ca.install_system").then(function (r) {
        if (!r.ok) { toast(UI.formatError(r)); return; }
        if (mobile) {
          state.caTrusted = true;
          closeModal();
          toast("根 CA 已加入 App 私有信任库并立即生效");
          renderApp();
        } else {
          toast("已打开系统安装向导，完成后请点「刷新状态」");
        }
      });
    };
    var chkBtn = document.getElementById("mCaCheck");
    if (chkBtn) chkBtn.onclick = function () {
      UI.callHost("ca.check_trust").then(function (r) {
        state.caTrusted = Boolean(r.ok && r.data.trusted);
        if (state.caTrusted) { closeModal(); toast("根 CA 已在受信任根存储中生效"); renderApp(); }
        else toast("尚未检测到该根 CA，请确认已安装至受信任的根证书颁发机构");
      });
    };
  }

  /* 弹窗 2：申领结果即时反馈弹窗 */
  function openEnrollResultModal(res) {
    var isPending = res.state === "PENDING_REVIEW";
    showModal(
      isPending ? "申领已提交人工审核" : "证书签发成功",
      (isPending
        ? '<span class="badge badge-warn">待人工审核 PENDING_REVIEW</span>'
        : '<div class="card-head"><span class="badge badge-ok">已签发 ISSUED</span><span class="badge badge-accent">公私钥已验真</span></div>') +
      '<div class="card"><div class="kv-list">' +
        '<div class="kv-row"><span class="kv-k">申请编号</span><span class="kv-v mono">' + UI.escapeHtml(res.application_id || "") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">公钥短指纹</span><span class="kv-v mono">' + UI.escapeHtml(res.pubkey_fp || "") + '</span></div>' +
        (isPending
          ? '<div class="kv-row"><span class="kv-k">后续指引</span><span class="kv-v">审批通过后可在「我的证书」刷新下载</span></div>'
          : '<div class="kv-row"><span class="kv-k">证书包内容</span><span class="kv-v">' + (res.bundle_mode === "USER_AS" ? "USER + AS（精简）" : "完整包（含 CA）") + '</span></div>' +
            '<div class="kv-row"><span class="kv-k">输出目录</span><span class="kv-v mono">' + UI.escapeHtml(res.out_dir || "") + '</span></div>') +
      '</div></div>',
      isPending
        ? '<button class="btn btn-primary btn-full" id="mResOk">知道了</button>'
        : '<button class="btn btn-secondary" id="mResDir">打开目录</button><button class="btn btn-primary" id="mResCerts">去我的证书</button>'
    );
    var okBtn = document.getElementById("mResOk");
    if (okBtn) okBtn.onclick = closeModal;
    var dirBtn = document.getElementById("mResDir");
    if (dirBtn) dirBtn.onclick = function () { UI.callHost("os.open_dir", { path: res.out_dir }); };
    var goCerts = document.getElementById("mResCerts");
    if (goCerts) goCerts.onclick = function () {
      closeModal();
      state.tab = "certs";
      state.subpage = null;
      loadCerts();
    };
  }

  /* 弹窗 3：脱敏操作日志弹窗 */
  function openLogsModal() {
    UI.callHost("logs.list").then(function (res) {
      var all = (res.ok && Array.isArray(res.data.items)) ? res.data.items : [];
      var filtered = all.filter(function (l) { return state.logFilter === "ALL" || l.level === "ERR"; });
      var listHtml = filtered.length
        ? filtered.map(function (l) {
            return '<div class="log-item"><div class="log-top"><span class="badge ' + (l.level === "OK" ? "badge-ok" : "badge-danger") + '">' + UI.escapeHtml(l.level) + '</span><span class="kv-v mono" style="flex:1;text-align:left">' + UI.escapeHtml(l.title) + '</span><span class="log-time mono">' + UI.escapeHtml(l.time) + '</span></div><div class="field-label">' + UI.escapeHtml(l.detail) + '</div></div>';
          }).join("")
        : '<div class="field-label">暂无匹配的日志记录。</div>';
      showModal(
        "操作日志（已脱敏）",
        '<div class="card-head"><div class="filter-pills">' +
          '<button class="filter-pill' + (state.logFilter === "ALL" ? " is-active" : "") + '" id="lfAll">全部</button>' +
          '<button class="filter-pill' + (state.logFilter === "ERR" ? " is-active" : "") + '" id="lfErr">仅错误</button>' +
        '</div><button class="btn-ghost" id="btnClrLog">清空</button></div>' + listHtml,
        '<button class="btn btn-primary btn-full" id="mLogClose">关闭</button>'
      );
      document.getElementById("lfAll").onclick = function () { state.logFilter = "ALL"; openLogsModal(); };
      document.getElementById("lfErr").onclick = function () { state.logFilter = "ERR"; openLogsModal(); };
      document.getElementById("btnClrLog").onclick = function () { UI.callHost("logs.clear").then(openLogsModal); };
      document.getElementById("mLogClose").onclick = closeModal;
    });
  }

  /* 拉取本人已签发证书列表 */
  function loadCerts() {
    if (!state.loggedIn) { goSettingsForLogin("请先在设置页登录目录账号"); return; }
    state.busy = true;
    renderApp();
    UI.callHost("certs.list", { state: state.certFilter, network_code: "", limit: 50 }).then(function (res) {
      state.busy = false;
      if (!res.ok) {
        if (res.http_status === 401) { state.loggedIn = false; goSettingsForLogin("会话已过期，请在设置页重新登录"); return; }
        toast(UI.formatError(res));
        renderApp();
        return;
      }
      var d = (res.data && res.data.data) ? res.data.data : res.data;
      state.certs = (d && Array.isArray(d.items)) ? d.items : [];
      state.certIdx = 0;
      renderApp();
    });
  }

  function openCertDetail(certId) {
    state.selectedCertId = certId;
    state.subpage = "cert-detail";
    state.renewStep = 0;
    state.renewResult = "";
    state.renewWipeOld = false;
    state.detailKeyPath = "";
    renderApp();
  }

  function renderTopbar() {
    var bar = document.getElementById("appTopbar");
    var envBadge = state.insecureTest ? '<span class="badge badge-danger">测试模式</span>' : "";
    if (state.subpage === "cert-detail" || state.subpage === "as-certs") {
      bar.innerHTML =
        '<div class="topbar-left"><button class="btn-ghost" id="btnBack">' + UI.icon("back") + ' 返回</button><h1 class="topbar-title">' + (state.subpage === "cert-detail" ? "证书详情" : "AS 证书同步") + '</h1></div>' +
        '<div class="topbar-right">' + envBadge + "</div>";
      document.getElementById("btnBack").onclick = function () { state.subpage = null; renderApp(); };
      return;
    }
    var titles = { account: "账号申领", voucher: "凭证申领", certs: "我的证书", settings: "设置" };
    var rightHtml = envBadge;
    if (state.tab === "account") {
      rightHtml += state.loggedIn
        ? '<button class="badge badge-accent" id="btnTopAuth">' + UI.escapeHtml(state.loginName) + "</button>"
        : '<button class="badge badge-neutral" id="btnTopAuth">去登录</button>';
    } else if (state.tab === "voucher") {
      rightHtml += '<span class="badge badge-neutral">免登录</span>';
    } else if (state.tab === "certs") {
      rightHtml += '<button class="btn btn-secondary btn-sm" id="btnRefCerts">' + UI.icon("refresh") + " 刷新</button>";
    }
    bar.innerHTML = '<div class="topbar-left"><h1 class="topbar-title">' + titles[state.tab] + '</h1></div><div class="topbar-right">' + rightHtml + "</div>";
    var topAuth = document.getElementById("btnTopAuth");
    if (topAuth) topAuth.onclick = function () { goSettingsForLogin(); };
    var refBtn = document.getElementById("btnRefCerts");
    if (refBtn) refBtn.onclick = loadCerts;
  }

  function renderTabbar() {
    var nav = document.getElementById("appTabbar");
    nav.classList.toggle("is-hidden", Boolean(state.subpage));
    var tabs = [
      { id: "account", label: "账号申领", ic: "userShield" },
      { id: "voucher", label: "凭证申领", ic: "qr" },
      { id: "certs", label: "我的证书", ic: "cert" },
      { id: "settings", label: "设置", ic: "settings" }
    ];
    nav.innerHTML = tabs.map(function (t) {
      return '<button class="tab-item' + (state.tab === t.id ? " is-active" : "") + '" data-tab="' + t.id + '">' +
        '<span class="tab-led"></span>' + UI.icon(t.ic) + "<span>" + t.label + "</span></button>";
    }).join("");
    nav.querySelectorAll(".tab-item").forEach(function (btn) {
      btn.onclick = function () {
        var next = btn.getAttribute("data-tab");
        state.tab = next;
        state.subpage = null;
        if (next === "certs") { loadCerts(); return; }
        renderApp();
      };
    });
  }

  var ctx = {
    state: state,
    toast: toast,
    showModal: showModal,
    closeModal: closeModal,
    applyProfile: applyProfile,
    goSettingsForLogin: goSettingsForLogin,
    openCaInstallModal: openCaInstallModal,
    openEnrollResultModal: openEnrollResultModal,
    openLogsModal: openLogsModal,
    openCertDetail: openCertDetail,
    loadCerts: loadCerts,
    renderApp: renderApp
  };

  function renderApp() {
    renderTopbar();
    renderTabbar();
    var body = document.getElementById("appBody");
    body.scrollTop = 0;
    if (state.subpage === "cert-detail") Views.renderCertDetail(body, ctx);
    else if (state.subpage === "as-certs") Views.renderAsPage(body, ctx);
    else if (state.tab === "account") Views.renderAccountTab(body, ctx);
    else if (state.tab === "voucher") Views.renderVoucherTab(body, ctx);
    else if (state.tab === "certs") Views.renderCertsTab(body, ctx);
    else Views.renderSettingsTab(body, ctx);
  }

  /* 响应 Android 系统返回键：优先关弹窗 -> 退二级页 -> 回首页 -> 交还系统退出 */
  window.__cisHandleBack = function () {
    var bd = document.getElementById("modalBackdrop");
    if (bd && !bd.hidden) { closeModal(); return true; }
    if (state.subpage) { state.subpage = null; renderApp(); return true; }
    if (state.tab !== "account") { state.tab = "account"; renderApp(); return true; }
    return false;
  };

  /* 启动时同步宿主持久化配置；若已勾选保存且有加密凭据则静默自动登录 */
  UI.callHost("app.init").then(function (res) {
    if (res.ok && res.data) {
      state.serverHost = res.data.server_host || "";
      state.serverPort = res.data.server_port || 9111;
      state.serverUrl = res.data.server_url || "";
      state.outDir = res.data.out_dir || "";
      state.insecureTest = Boolean(res.data.insecure);
      state.caTrusted = Boolean(res.data.ca_trusted);
      state.autoLogin = Boolean(res.data.auto_login);
      state.hasSavedPassword = Boolean(res.data.has_saved_password);
      state.loggedIn = Boolean(res.data.logged_in);
      state.loginName = res.data.login_name || "";
    }
    renderApp();
    if (!state.loggedIn && state.autoLogin && state.hasSavedPassword && state.serverUrl && state.loginName) {
      state.busy = true;
      renderApp();
      UI.callHost("auth.login", {
        login_name: state.loginName, password: "", remember: true, use_saved: true
      }).then(function (lr) {
        state.busy = false;
        if (lr.ok && lr.data) {
          state.loggedIn = true;
          state.loginName = lr.data.login_name || state.loginName;
          applyProfile(lr.data.profile);
          toast("已自动登录：" + state.loginName);
        } else {
          toast("自动登录失败：" + UI.formatError(lr));
        }
        renderApp();
      });
    }
  });
})();
