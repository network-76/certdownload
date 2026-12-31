/*
 * 中文模块说明：CIS 证书助手共享主控逻辑（初始化同步、导航调度、中英文切换与 3 个专用弹窗）。
 * 取消独立登录弹层，未登录统一跳转「设置」页完成服务器配置与登录。
 */
(function () {
  "use strict";

  var UI = window.CisAppUI;
  var Views = window.CisAppViews;
  var I18n = window.CisI18n;
  function t(k, v) { return I18n.t(k, v); }

  var state = {
    tab: "account",
    subpage: null,
    voucherSeg: "scan",
    busy: false,

    serverHost: "",
    serverPort: 443,
    serverUrl: "",
    outDir: "",
    insecureTest: false,
    caTrusted: false,
    caDownloadUrl: "",
    settingsMoreOpen: false,
    autoLogin: false,
    hasSavedPassword: false,
    loggedIn: false,
    offline: (typeof navigator !== "undefined" && navigator.onLine === false),
    loginName: "",
    loginPassDraft: "",
    clientDeviceId: "",
    clientDeviceName: "",
    clientPlatform: "",

    profile: { displayName: "", department: "", matched: false, devices: [], networks: [], templates: [] },
    enroll: {
      device: "",
      network: "",
      template: "",
      protocolRole: "REQ",
      certType: "PERSONAL",
      bundleMode: "USER_AS",
      validityDays: 90,
      requestSn: "APP-" + Date.now().toString(36).toUpperCase(),
      advOpen: false
    },
    voucher: {
      scanInput: "", scanMeta: null, scanResult: null,
      guestToken: "", guestMeta: null, guestCode: "", guestLast4: "", guestP12: false, guestP12Pass: "",
      testToken: "", testMeta: null, testCode: ""
    },
    certScope: "LOCAL",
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
        '<div class="modal-head"><h3 class="modal-title">' + UI.escapeHtml(title) + '</h3><button class="btn-ghost" id="btnCloseM" aria-label="' + UI.escapeHtml(t("common.close")) + '">' + UI.icon("close") + '</button></div>' +
        '<div class="modal-body">' + bodyHtml + '</div>' +
        (footHtml ? '<div class="modal-foot">' + footHtml + '</div>' : "") +
      '</div>';
    document.getElementById("btnCloseM").onclick = closeModal;
    bd.onclick = function (ev) { if (ev.target === bd) closeModal(); };
  }

  /* 引导至设置页完成服务器配置与登录 */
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
    /* 仅当命中服务端预选策略时覆盖客户端默认 90 天有效期 */
    if (def.matched && def.default_validity_days) state.enroll.validityDays = def.default_validity_days;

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

  /* 弹窗 1：HTTPS 私有根 CA 指纹核对与信任安装 */
  function openCaInstallModal(info) {
    var mobile = UI.isMobile();
    var guideText = mobile ? t("caModal.guideMobile") : t("caModal.guideDesktop");
    var footHtml = mobile
      ? '<button class="btn btn-secondary" id="mCaCancel">' + UI.escapeHtml(t("common.cancel")) + '</button><button class="btn btn-primary" id="mCaGo">' + UI.escapeHtml(t("caModal.trustBtn")) + '</button>'
      : '<button class="btn btn-secondary" id="mCaCheck">' + UI.escapeHtml(t("caModal.refreshBtn")) + '</button><button class="btn btn-primary" id="mCaGo">' + UI.escapeHtml(t("caModal.installWinBtn")) + '</button>';
    showModal(
      t("caModal.title"),
      '<div class="field-label">' + UI.escapeHtml(t("caModal.intro")) + '</div>' +
      '<div class="card">' +
        '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("caModal.issuer")) + '</span><span class="kv-v">' + UI.escapeHtml(info.issuer || info.subject || "-") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("caModal.validity")) + '</span><span class="kv-v">' + UI.escapeHtml(info.not_before || "") + ' ~ ' + UI.escapeHtml(info.not_after || "") + '</span></div>' +
        '<div class="field"><span class="field-label">' + UI.escapeHtml(t("caModal.fp")) + '</span><div class="mono" style="font-size:12px;color:var(--accent);word-break:break-all;user-select:text">' + UI.escapeHtml(info.sha256 || "") + '</div></div>' +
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
          toast(t("caModal.trustedMobileToast"));
          renderApp();
        } else {
          toast(t("caModal.openedWinToast"));
        }
      });
    };
    var chkBtn = document.getElementById("mCaCheck");
    if (chkBtn) chkBtn.onclick = function () {
      UI.callHost("ca.check_trust").then(function (r) {
        state.caTrusted = Boolean(r.ok && r.data.trusted);
        if (state.caTrusted) { closeModal(); toast(t("caModal.trustedWinToast")); renderApp(); }
        else toast(t("caModal.notTrustedWinToast"));
      });
    };
  }

  /* 弹窗 2：申领结果即时反馈弹窗 */
  function openEnrollResultModal(res) {
    var isPending = res.state === "PENDING_REVIEW";
    showModal(
      isPending ? t("enrollRes.pendingTitle") : t("enrollRes.issuedTitle"),
      (isPending
        ? '<span class="badge badge-warn">' + UI.escapeHtml(t("status.pendingReview")) + '</span>'
        : '<div class="card-head"><span class="badge badge-ok">' + UI.escapeHtml(t("status.issued")) + '</span><span class="badge badge-accent">' + UI.escapeHtml(t("status.keyVerified")) + '</span></div>') +
      '<div class="card"><div class="kv-list">' +
        '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("enrollRes.appId")) + '</span><span class="kv-v mono">' + UI.escapeHtml(res.application_id || "") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("enrollRes.fp")) + '</span><span class="kv-v mono">' + UI.escapeHtml(res.pubkey_fp || "") + '</span></div>' +
        (isPending
          ? '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("enrollRes.next")) + '</span><span class="kv-v">' + UI.escapeHtml(t("enrollRes.nextHint")) + '</span></div>'
          : '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("enrollRes.bundle")) + '</span><span class="kv-v">' + UI.escapeHtml(res.bundle_mode === "USER_AS" ? t("bundle.userAs") : t("bundle.full")) + '</span></div>' +
            '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("enrollRes.outDir")) + '</span><span class="kv-v mono">' + UI.escapeHtml(res.out_dir || "") + '</span></div>') +
      '</div></div>',
      isPending
        ? '<button class="btn btn-primary btn-full" id="mResOk">' + UI.escapeHtml(t("enrollRes.gotIt")) + '</button>'
        : '<button class="btn btn-secondary" id="mResDir">' + UI.escapeHtml(t("common.openDir")) + '</button><button class="btn btn-primary" id="mResCerts">' + UI.escapeHtml(t("enrollRes.goCerts")) + '</button>'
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
        : '<div class="field-label">' + UI.escapeHtml(t("logs.empty")) + '</div>';
      showModal(
        t("logs.title"),
        '<div class="card-head"><div class="filter-pills">' +
          '<button class="filter-pill' + (state.logFilter === "ALL" ? " is-active" : "") + '" id="lfAll">' + UI.escapeHtml(t("logs.all")) + '</button>' +
          '<button class="filter-pill' + (state.logFilter === "ERR" ? " is-active" : "") + '" id="lfErr">' + UI.escapeHtml(t("logs.errOnly")) + '</button>' +
        '</div><button class="btn-ghost" id="btnClrLog">' + UI.escapeHtml(t("logs.clear")) + '</button></div>' + listHtml,
        '<button class="btn btn-primary btn-full" id="mLogClose">' + UI.escapeHtml(t("common.close")) + '</button>'
      );
      document.getElementById("lfAll").onclick = function () { state.logFilter = "ALL"; openLogsModal(); };
      document.getElementById("lfErr").onclick = function () { state.logFilter = "ERR"; openLogsModal(); };
      document.getElementById("btnClrLog").onclick = function () { UI.callHost("logs.clear").then(openLogsModal); };
      document.getElementById("mLogClose").onclick = closeModal;
    });
  }

  /* 判断桥接错误是否属于网络连接不可达 */
  function isNetworkFailure(res) {
    if (!res || res.ok) return false;
    if (typeof navigator !== "undefined" && navigator.onLine === false) return true;
    if (res.http_status && res.http_status !== 0) return false;
    var msg = String(res.error_message || "").toLowerCase();
    return /network|connect|timeout|unreachable|offline|socket|winhttp|网络|连接|超时|不可达/.test(msg);
  }

  /* 供前端事件或原生宿主推送网络可达性变化 */
  function setOffline(flag) {
    var next = Boolean(flag);
    if (state.offline === next) return;
    state.offline = next;
    renderApp();
  }
  window.__cisSetOffline = setOffline;
  window.addEventListener("offline", function () { setOffline(true); });
  window.addEventListener("online", function () { setOffline(false); });

  /* 拉取本人已签发证书列表 */
  function loadCerts() {
    if (!state.loggedIn) { goSettingsForLogin(t("enroll.needLoginToast")); return; }
    state.busy = true;
    renderApp();
    UI.callHost("certs.list", { state: state.certFilter, network_code: "", limit: 50 }).then(function (res) {
      state.busy = false;
      if (!res.ok) {
        if (res.http_status === 401) { state.loggedIn = false; goSettingsForLogin(t("settings.sessionExpired")); return; }
        if (isNetworkFailure(res)) state.offline = true;
        toast(UI.formatError(res));
        renderApp();
        return;
      }
      state.offline = false;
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
    var envBadge = state.insecureTest ? '<span class="badge badge-danger">' + UI.escapeHtml(t("top.testMode")) + '</span>' : "";
    var offlineBadge = state.offline ? '<span class="badge badge-danger">' + UI.escapeHtml(t("top.offline")) + '</span>' : "";
    if (state.subpage === "cert-detail" || state.subpage === "as-certs") {
      bar.innerHTML =
        '<div class="topbar-left"><button class="btn-ghost" id="btnBack">' + UI.icon("back") + ' ' + UI.escapeHtml(t("top.back")) + '</button><h1 class="topbar-title">' + UI.escapeHtml(state.subpage === "cert-detail" ? t("top.certDetail") : t("top.asSync")) + '</h1></div>' +
        '<div class="topbar-right">' + offlineBadge + envBadge + "</div>";
      document.getElementById("btnBack").onclick = function () { state.subpage = null; renderApp(); };
      return;
    }
    var titles = { account: t("tab.account"), voucher: t("tab.voucher"), certs: t("tab.certs"), settings: t("tab.settings") };
    var rightHtml = offlineBadge + envBadge;
    if (state.tab === "account") {
      rightHtml += state.loggedIn
        ? '<button class="badge badge-accent" id="btnTopAuth">' + UI.escapeHtml(state.loginName) + "</button>"
        : '<button class="badge badge-neutral" id="btnTopAuth">' + UI.escapeHtml(t("top.goLogin")) + '</button>';
    } else if (state.tab === "voucher") {
      rightHtml += '<span class="badge badge-neutral">' + UI.escapeHtml(t("top.noLogin")) + '</span>';
    } else if (state.tab === "certs") {
      rightHtml += '<button class="btn btn-secondary btn-sm" id="btnRefCerts">' + UI.icon("refresh") + " " + UI.escapeHtml(t("top.refresh")) + "</button>";
    }
    bar.innerHTML = '<div class="topbar-left"><h1 class="topbar-title">' + UI.escapeHtml(titles[state.tab]) + '</h1></div><div class="topbar-right">' + rightHtml + "</div>";
    var topAuth = document.getElementById("btnTopAuth");
    if (topAuth) topAuth.onclick = function () { goSettingsForLogin(); };
    var refBtn = document.getElementById("btnRefCerts");
    if (refBtn) refBtn.onclick = loadCerts;
  }

  function renderTabbar() {
    var nav = document.getElementById("appTabbar");
    nav.setAttribute("aria-label", t("nav.mainAria"));
    nav.classList.toggle("is-hidden", Boolean(state.subpage));
    var tabs = [
      { id: "account", label: t("tab.account"), ic: "userShield" },
      { id: "voucher", label: t("tab.voucher"), ic: "qr" },
      { id: "certs", label: t("tab.certs"), ic: "cert" },
      { id: "settings", label: t("tab.settings"), ic: "settings" }
    ];
    nav.innerHTML = tabs.map(function (item) {
      return '<button class="tab-item' + (state.tab === item.id ? " is-active" : "") + '" data-tab="' + item.id + '">' +
        '<span class="tab-led"></span>' + UI.icon(item.ic) + "<span>" + UI.escapeHtml(item.label) + "</span></button>";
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

  /* 清空当前账号会话相关的证书与预选缓存（登出或切换账号时调用） */
  function resetAccountSession() {
    state.loggedIn = false;
    state.certs = [];
    state.selectedCertId = "";
    state.detailKeyPath = "";
    state.certIdx = 0;
    state.certScope = "LOCAL";
    state.asResult = null;
    state.profile = { displayName: "", department: "", matched: false, devices: [], networks: [], templates: [] };
  }

  var ctx = {
    state: state,
    t: t,
    toast: toast,
    showModal: showModal,
    closeModal: closeModal,
    applyProfile: applyProfile,
    resetAccountSession: resetAccountSession,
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

  /* 响应 Android 系统返回键 */
  window.__cisHandleBack = function () {
    var bd = document.getElementById("modalBackdrop");
    if (bd && !bd.hidden) { closeModal(); return true; }
    if (state.subpage) { state.subpage = null; renderApp(); return true; }
    if (state.tab !== "account") { state.tab = "account"; renderApp(); return true; }
    return false;
  };

  /* 移动端二级页（证书详情、AS 证书同步）支持从左向右滑动返回上一页 */
  (function mountSwipeBack() {
    var shell = document.getElementById("appShell");
    var body = document.getElementById("appBody");
    if (!shell || !body) return;
    var startX = 0, startY = 0, dx = 0, dy = 0, tracking = false, isHoriz = false;

    function resetDrag() {
      body.style.transition = "transform 160ms ease";
      body.style.transform = "";
      setTimeout(function () { body.style.transition = ""; }, 180);
    }

    shell.addEventListener("touchstart", function (ev) {
      if (!UI.isMobile() || !state.subpage || ev.touches.length !== 1) return;
      var bd = document.getElementById("modalBackdrop");
      if (bd && !bd.hidden) return;
      var pt = ev.touches[0];
      if (pt.clientX > 48) return;
      var tag = ev.target && ev.target.tagName ? ev.target.tagName.toLowerCase() : "";
      if (tag === "input" || tag === "textarea" || tag === "select") return;
      startX = pt.clientX;
      startY = pt.clientY;
      dx = 0;
      dy = 0;
      tracking = true;
      isHoriz = false;
    }, { passive: true });

    shell.addEventListener("touchmove", function (ev) {
      if (!tracking || ev.touches.length !== 1) return;
      var pt = ev.touches[0];
      dx = pt.clientX - startX;
      dy = pt.clientY - startY;
      if (!isHoriz) {
        if (Math.abs(dx) < 10 && Math.abs(dy) < 10) return;
        if (dx <= 0 || Math.abs(dy) > Math.abs(dx)) {
          tracking = false;
          return;
        }
        isHoriz = true;
        body.style.transition = "none";
      }
      var pull = Math.max(0, Math.min(180, dx));
      body.style.transform = "translate3d(" + pull + "px,0,0)";
    }, { passive: true });

    function finish() {
      if (!tracking) return;
      tracking = false;
      var movedX = dx, movedY = dy, horizontal = isHoriz;
      body.style.transition = "";
      body.style.transform = "";
      if (horizontal && movedX >= 72 && movedX > Math.abs(movedY) * 1.4 && state.subpage) {
        state.subpage = null;
        renderApp();
        return;
      }
      if (horizontal) resetDrag();
    }
    shell.addEventListener("touchend", finish, { passive: true });
    shell.addEventListener("touchcancel", function () {
      if (!tracking) return;
      tracking = false;
      if (isHoriz) resetDrag();
    }, { passive: true });
  })();

  /* 启动时同步宿主持久化配置；若已勾选保存且有加密凭据则静默自动登录 */
  UI.callHost("app.init").then(function (res) {
    if (res.ok && res.data) {
      state.serverHost = res.data.server_host || "";
      state.serverPort = res.data.server_port || 443;
      state.serverUrl = res.data.server_url || "";
      state.outDir = res.data.out_dir || "";
      state.insecureTest = Boolean(res.data.insecure);
      state.caTrusted = Boolean(res.data.ca_trusted);
      state.caDownloadUrl = res.data.ca_download_url || "";
      state.autoLogin = Boolean(res.data.auto_login);
      state.hasSavedPassword = Boolean(res.data.has_saved_password);
      state.loggedIn = Boolean(res.data.logged_in);
      state.loginName = res.data.login_name || "";
      state.clientDeviceId = res.data.client_device_id || "";
      state.clientDeviceName = res.data.client_device_name || "";
      state.clientPlatform = res.data.client_platform || "";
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
          toast(t("settings.autoLoginOk", { name: state.loginName }));
        } else {
          toast(t("settings.autoLoginFail", { err: UI.formatError(lr) }));
        }
        renderApp();
      });
    }
  });
})();
