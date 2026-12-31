/*
 * 中文模块说明：共享前端二级页「AS 证书同步」与 Tab 4「设置」（支持中英文实时切换）。
 * - 根 CA 状态徽章移至「HTTPS 私有可信根 CA」标题右侧，与「已登录」对齐，移除卡片内「信任状态」行。
 * - 移除设备名称括号说明文案。
 */
(function (global) {
  "use strict";

  var UI = global.CisAppUI;
  var I18n = global.CisI18n;

  /* 渲染二级页 B：AS 证书同步 */
  function renderAsPage(body, ctx) {
    var t = ctx.t;
    var s = ctx.state;
    var a = s.asResult;
    var items = (a && a.data && a.data.certificates) ? a.data.certificates : [];
    var nets = s.profile.networks || [];
    var asModes = [
      { code: "DUAL", label: t("as.modeDual") },
      { code: "PRIMARY", label: t("as.modePrimary") },
      { code: "CANDIDATE", label: t("as.modeCandidate") }
    ];
    var asProtos = [
      { code: "AS_SM_SM", label: "WAPI 2.0" },
      { code: "WAPI_1_0_ECDSA", label: "WAPI 1.0" }
    ];
    var isWapi1 = (s.asProto === "WAPI_1_0_ECDSA");
    var slotLabelMap = { PRIMARY: t("as.slotPrimary"), CANDIDATE: t("as.slotCandidate") };
    var roleLabelMap = {
      AS: t("as.roleSelfSigned"),
      AS_SIGN: t("as.roleSign"),
      AS_ENC: t("as.roleEnc"),
      CA_INT: t("as.roleCaInt"),
      CA_ROOT: t("as.roleCaRoot")
    };
    var netFieldHtml = nets.length
      ? '<select class="select" id="inpAsNet">' +
          nets.map(function (n) {
            var lbl = n.network_name ? (n.network_name + " (" + n.network_code + ")") : n.network_code;
            return '<option value="' + UI.escapeHtml(n.network_code) + '"' + (s.asNet === n.network_code ? " selected" : "") + ">" + UI.escapeHtml(lbl) + "</option>";
          }).join("") +
        "</select>"
      : '<input class="input mono" id="inpAsNet" placeholder="' + UI.escapeHtml(t("as.networkPh")) + '" value="' + UI.escapeHtml(s.asNet) + '" />';
    var rotText = (a && a.data && a.data.rotation_state === "DUAL_TRANSITION") ? t("as.rotTransition") : t("as.rotStable");

    body.innerHTML =
      '<div class="card card-form">' +
        '<div class="field"><label class="field-label" for="inpAsNet">' + UI.escapeHtml(t("as.network")) + '</label>' + netFieldHtml + '</div>' +
        '<div class="field"><span class="field-label">' + UI.escapeHtml(t("as.proto")) + '</span><div class="radio-group is-row">' +
          asProtos.map(function (p) {
            return '<button type="button" class="radio-option' + (s.asProto === p.code ? " is-checked" : "") + '" data-asp="' + p.code + '"><span class="radio-dot"></span><span>' + UI.escapeHtml(p.label) + "</span></button>";
          }).join("") +
        '</div></div>' +
        (isWapi1 ? "" :
          '<div class="field"><span class="field-label">' + UI.escapeHtml(t("as.mode")) + '</span><div class="radio-group is-row">' +
            asModes.map(function (m) {
              return '<button type="button" class="radio-option' + (s.asMode === m.code ? " is-checked" : "") + '" data-asm="' + m.code + '"><span class="radio-dot"></span><span>' + UI.escapeHtml(m.label) + "</span></button>";
            }).join("") +
          '</div></div>' +
          '<div class="switch-row">' +
            '<div class="switch-meta"><span class="switch-icon' + (s.asWithCa ? " is-on" : "") + '">' + UI.icon("network") + '</span><div><div class="card-title">' + UI.escapeHtml(t("as.withCaTitle")) + '</div><div class="field-label">' + UI.escapeHtml(t("as.withCaHint")) + '</div></div></div>' +
            '<button type="button" class="toggle-switch' + (s.asWithCa ? " is-on" : "") + '" id="swAsCa"><span class="toggle-thumb"></span></button>' +
          '</div>') +
        '<button class="btn btn-primary btn-full" id="btnFetchAs"' + (s.busy ? " disabled" : "") + '>' + UI.icon("download") + ' ' + UI.escapeHtml(s.busy ? t("as.syncingBtn") : t("as.syncBtn")) + '</button>' +
      '</div>' +
      (a ? '<div class="section-label">' + UI.escapeHtml(t("as.resultSection")) + '</div><div class="card">' +
        '<div class="card-head"><span class="badge ' + ((a.data && a.data.rotation_state === "DUAL_TRANSITION") ? "badge-warn" : "badge-ok") + '">' + UI.escapeHtml(rotText) + '</span><button class="btn-ghost" id="btnOpenAsDir">' + UI.escapeHtml(t("common.openDir")) + '</button></div>' +
        '<div class="kv-list">' +
          '<div class="kv-row"><span class="kv-k">ETag</span><span class="kv-v mono">' + UI.escapeHtml(((a.data && a.data.etag) || "-").slice(0, 20)) + '</span></div>' +
          items.map(function (it) {
            var slotTxt = slotLabelMap[it.as_slot] || roleLabelMap[it.role] || it.as_slot || it.role;
            var roleTxt = roleLabelMap[it.role] || it.role;
            return '<div class="kv-row"><span class="badge badge-neutral">' + UI.escapeHtml(slotTxt) + '</span><span class="kv-v">' + UI.escapeHtml(roleTxt) + ' · ' + UI.escapeHtml((it.not_after || "").slice(0, 10)) + '</span></div>';
          }).join("") +
        '</div></div>' : "");

    var netEl = document.getElementById("inpAsNet");
    if (netEl.tagName === "SELECT") {
      if (!s.asNet && nets.length) s.asNet = nets[0].network_code;
      netEl.onchange = function (ev) { s.asNet = ev.target.value; };
    } else {
      netEl.oninput = function (ev) { s.asNet = ev.target.value.trim(); };
    }
    body.querySelectorAll("[data-asp]").forEach(function (b) {
      b.onclick = function () { s.asProto = b.getAttribute("data-asp"); ctx.renderApp(); };
    });
    body.querySelectorAll("[data-asm]").forEach(function (b) {
      b.onclick = function () { s.asMode = b.getAttribute("data-asm"); ctx.renderApp(); };
    });
    var swCa = document.getElementById("swAsCa");
    if (swCa) swCa.onclick = function () { s.asWithCa = !s.asWithCa; ctx.renderApp(); };
    document.getElementById("btnFetchAs").onclick = function () {
      s.busy = true; ctx.renderApp();
      UI.callHost("certs.fetch_as", {
        network_code: s.asNet, protocol_family: s.asProto,
        as_mode: isWapi1 ? "PRIMARY" : s.asMode, include_ca: isWapi1 ? false : s.asWithCa
      }).then(function (res) {
        s.busy = false;
        if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
        s.asResult = res.data.payload || {};
        s.asOutDir = res.data.out_dir || "";
        ctx.toast(t("as.syncDone"));
        ctx.renderApp();
      });
    };
    var openDir = document.getElementById("btnOpenAsDir");
    if (openDir) openDir.onclick = function () { UI.callHost("os.open_dir", { path: s.asOutDir }); };
  }

  /* 渲染 Tab 4：设置 */
  function renderSettingsTab(body, ctx) {
    var t = ctx.t;
    var s = ctx.state;
    var lang = I18n.getLang();
    var MASK_PASS = "***";
    var passDisplay = s.loginPassDraft ? s.loginPassDraft : (s.hasSavedPassword ? MASK_PASS : "");
    var authBadge = s.loggedIn
      ? (s.offline
          ? '<span class="badge badge-warn">' + UI.escapeHtml(t("settings.loggedIn") + " · " + t("top.offline")) + '</span>'
          : '<span class="badge badge-ok">' + UI.escapeHtml(t("settings.loggedIn")) + '</span>')
      : '<span class="badge badge-neutral">' + UI.escapeHtml(t("settings.loggedOut")) + '</span>';
    var caBadge = s.caTrusted
      ? '<span class="badge badge-ok">' + UI.escapeHtml(t("settings.caTrusted")) + '</span>'
      : '<span class="badge badge-warn">' + UI.escapeHtml(t("settings.caUntrusted")) + '</span>';

    var isMobile = UI.isMobile();
    var caUrlLabel = isMobile ? t("settings.caUrl") : t("settings.caUrlDesktop");
    var caUrlSideBtn = isMobile
      ? '<button type="button" class="btn btn-secondary btn-sm" id="btnScanCaUrl">' + UI.icon("qr") + ' ' + UI.escapeHtml(t("settings.scanCaUrl")) + '</button>'
      : '<button type="button" class="btn btn-secondary btn-sm" id="btnPasteCaUrl">' + UI.icon("copy") + ' ' + UI.escapeHtml(t("settings.pasteCaUrl")) + '</button>';

    body.innerHTML =
      '<div class="section-head">' +
        '<div class="section-label">' + UI.escapeHtml(t("settings.serverSection")) + '</div>' +
        authBadge +
      '</div>' +
      '<div class="card card-form">' +
        '<div class="field-row field-row-wide">' +
          '<div class="field"><label class="field-label" for="inpHost">' + UI.escapeHtml(t("settings.host")) + '</label><input class="input mono" id="inpHost" placeholder="192.168.100.119" value="' + UI.escapeHtml(s.serverHost) + '" /></div>' +
          '<div class="field"><label class="field-label" for="inpPort">' + UI.escapeHtml(t("settings.port")) + '</label><input class="input mono" id="inpPort" type="number" inputmode="numeric" value="' + UI.escapeHtml(s.serverPort) + '" /></div>' +
        '</div>' +
        '<div class="field-row field-row-wide">' +
          '<div class="field"><label class="field-label" for="inpUser">' + UI.escapeHtml(t("settings.user")) + '</label><input class="input" id="inpUser" placeholder="' + UI.escapeHtml(t("settings.userPh")) + '" value="' + UI.escapeHtml(s.loginName) + '" /></div>' +
          '<div class="field"><label class="field-label" for="inpPass">' + UI.escapeHtml(t("settings.pass")) + '</label><input class="input" type="password" id="inpPass" placeholder="' + UI.escapeHtml(t("settings.passPh")) + '" value="' + UI.escapeHtml(passDisplay) + '" /></div>' +
        '</div>' +
        '<div class="input-group">' +
          '<button class="btn ' + (s.loggedIn ? "btn-secondary" : "btn-primary") + '" style="flex:1" id="btnDoLogin"' + (s.busy ? " disabled" : "") + '>' + UI.escapeHtml(s.busy ? (s.loggedIn ? t("settings.processing") : t("settings.loggingIn")) : (s.loggedIn ? t("settings.logout") : t("settings.login"))) + '</button>' +
          '<button type="button" class="btn btn-secondary btn-action-side btn-check' + (s.autoLogin ? " is-checked" : "") + '" id="chkSave" role="checkbox" aria-checked="' + (s.autoLogin ? "true" : "false") + '"><span class="check-box">' + (s.autoLogin ? "&#10003;" : "") + '</span><span>' + UI.escapeHtml(t("settings.saveCred")) + '</span></button>' +
        '</div>' +
        '<div class="switch-row">' +
          '<div class="switch-meta"><span class="switch-icon is-danger' + (s.insecureTest ? " is-on" : "") + '">' + UI.icon("alert") + '</span><div><div class="card-title">' + UI.escapeHtml(t("settings.insecureTitle")) + '</div><div class="field-label">' + UI.escapeHtml(t("settings.insecureHint")) + '</div></div></div>' +
          '<button type="button" class="toggle-switch' + (s.insecureTest ? " is-on" : "") + '" id="swInsec"><span class="toggle-thumb"></span></button>' +
        '</div>' +
      '</div>' +
      '<div class="section-head">' +
        '<div class="section-label">' + UI.escapeHtml(t("settings.caSection")) + '</div>' +
        caBadge +
      '</div>' +
      '<div class="card card-form">' +
        '<div class="input-group">' +
          '<button class="btn btn-primary" style="flex:1" id="btnDlCa"' + (s.busy ? " disabled" : "") + '>' + UI.icon("shieldCheck") + ' ' + UI.escapeHtml(t("settings.dlInstallCa")) + '</button>' +
          '<button class="btn btn-secondary btn-action-side" id="btnImpCa">' + UI.escapeHtml(t("settings.importCa")) + '</button>' +
        '</div>' +
        '<div class="field">' +
          '<label class="field-label" for="inpCaUrl">' + UI.escapeHtml(caUrlLabel) + '</label>' +
          '<div class="input-group">' +
            '<input class="input mono" id="inpCaUrl" placeholder="' + UI.escapeHtml(t("settings.caUrlPh")) + '" value="' + UI.escapeHtml(s.caDownloadUrl || "") + '" />' +
            caUrlSideBtn +
          '</div>' +
        '</div>' +
      '</div>' +
      '<button type="button" class="section-head" style="width:100%;background:none;border:none;padding:6px 2px;cursor:pointer;text-align:left" id="btnToggleMore" aria-expanded="' + (s.settingsMoreOpen ? "true" : "false") + '">' +
        '<span class="section-label" style="margin:0">' + (s.settingsMoreOpen ? "▾ " : "▸ ") + UI.escapeHtml(t("settings.moreSection")) + '</span>' +
      '</button>' +
      (s.settingsMoreOpen
        ? '<div class="card card-form">' +
            '<div class="field-row-lang">' +
              '<span class="field-label">' + UI.escapeHtml(t("settings.language")) + '</span>' +
              '<div class="segmented is-two lang-seg">' +
                '<button type="button" class="seg-btn' + (lang === "zh" ? " is-active" : "") + '" data-lang="zh">中文</button>' +
                '<button type="button" class="seg-btn' + (lang === "en" ? " is-active" : "") + '" data-lang="en">EN</button>' +
              '</div>' +
            '</div>' +
            '<div class="field">' +
              '<label class="field-label" for="inpDevName">' + UI.escapeHtml(t("settings.deviceName")) + '</label>' +
              '<div class="input-group">' +
                '<input class="input" id="inpDevName" maxlength="64" placeholder="' + UI.escapeHtml(t("settings.deviceNamePh")) + '" value="' + UI.escapeHtml(s.clientDeviceName || "") + '" />' +
                '<button class="btn btn-secondary btn-sm" id="btnSaveDev">' + UI.escapeHtml(t("common.save")) + '</button>' +
              '</div>' +
            '</div>' +
            '<button class="btn btn-secondary btn-full" id="btnLogs">' + UI.icon("log") + ' ' + UI.escapeHtml(t("settings.viewLogs")) + '</button>' +
          '</div>'
        : '');

    var userEl = document.getElementById("inpUser");
    var passEl = document.getElementById("inpPass");
    var caUrlEl = document.getElementById("inpCaUrl");
    var devEl = document.getElementById("inpDevName");
    userEl.oninput = function (ev) { s.loginName = ev.target.value; };
    caUrlEl.oninput = function (ev) { s.caDownloadUrl = ev.target.value.trim(); };
    if (devEl) devEl.oninput = function (ev) { s.clientDeviceName = ev.target.value; };
    passEl.onfocus = function () {
      if (passEl.value === MASK_PASS && !s.loginPassDraft) passEl.select();
    };
    passEl.oninput = function (ev) { s.loginPassDraft = ev.target.value; };

    /* 同步表单草稿避免重渲染丢失输入 */
    function syncFormDrafts() {
      s.serverHost = document.getElementById("inpHost").value.trim();
      var p = parseInt(document.getElementById("inpPort").value, 10);
      s.serverPort = isNaN(p) ? 443 : p;
      s.loginName = userEl.value.trim();
      s.caDownloadUrl = caUrlEl.value.trim();
      if (devEl) s.clientDeviceName = devEl.value.trim();
      var pv = passEl.value;
      if (!(pv === MASK_PASS && !s.loginPassDraft && s.hasSavedPassword)) {
        s.loginPassDraft = pv;
      }
    }

    function collectAndSave() {
      syncFormDrafts();
      return UI.callHost("settings.save", {
        server_host: s.serverHost,
        server_port: s.serverPort,
        insecure: s.insecureTest,
        ca_download_url: s.caDownloadUrl,
        client_device_name: s.clientDeviceName
      }).then(function (r) {
        if (r.ok && r.data) {
          s.serverUrl = r.data.server_url || "";
          if (typeof r.data.ca_download_url === "string") {
            s.caDownloadUrl = r.data.ca_download_url;
          }
          s.hasSavedPassword = Boolean(r.data.has_saved_password);
          if (typeof r.data.client_device_name === "string") {
            s.clientDeviceName = r.data.client_device_name;
          }
        }
        return r;
      });
    }

    document.getElementById("btnToggleMore").onclick = function () {
      syncFormDrafts();
      s.settingsMoreOpen = !s.settingsMoreOpen;
      ctx.renderApp();
    };
    body.querySelectorAll("[data-lang]").forEach(function (b) {
      b.onclick = function () {
        syncFormDrafts();
        I18n.setLang(b.getAttribute("data-lang"));
        ctx.renderApp();
      };
    });
    var btnSaveDev = document.getElementById("btnSaveDev");
    if (btnSaveDev) btnSaveDev.onclick = function () {
      collectAndSave().then(function (r) {
        if (!r.ok) { ctx.toast(UI.formatError(r)); return; }
        ctx.toast(t("settings.devSaved"));
        ctx.renderApp();
      });
    };
    document.getElementById("chkSave").onclick = function () {
      syncFormDrafts();
      s.autoLogin = !s.autoLogin;
      ctx.renderApp();
    };
    var swInsec = document.getElementById("swInsec");
    if (swInsec) swInsec.onclick = function () {
      syncFormDrafts();
      s.insecureTest = !s.insecureTest;
      collectAndSave().then(function () { ctx.renderApp(); });
    };
    document.getElementById("btnDoLogin").onclick = function () {
      if (s.loggedIn) {
        UI.callHost("auth.logout").then(function () {
          ctx.resetAccountSession();
          ctx.toast(t("settings.loggedOutToast"));
          ctx.renderApp();
        });
        return;
      }
      var u = userEl.value.trim();
      var prevLogin = s.loggedIn ? s.loginName : "";
      var rawPass = passEl.value;
      var useSaved = (rawPass === MASK_PASS && !s.loginPassDraft && s.hasSavedPassword);
      var submitPass = useSaved ? "" : rawPass;
      syncFormDrafts();
      if (!s.serverHost) { ctx.toast(t("settings.needHost")); document.getElementById("inpHost").focus(); return; }
      if (!u) { ctx.toast(t("settings.needUser")); return; }
      if (!submitPass && !useSaved) { ctx.toast(t("settings.needPass")); return; }
      s.busy = true; ctx.renderApp();
      collectAndSave().then(function (sr) {
        if (!sr.ok) { s.busy = false; ctx.toast(UI.formatError(sr)); ctx.renderApp(); return; }
        return UI.callHost("auth.login", {
          login_name: u, password: submitPass, remember: s.autoLogin, use_saved: useSaved
        }).then(function (res) {
          s.busy = false;
          if (!res.ok) {
            var errRaw = String(res.error_message || "");
            var isCredErr = res.http_status === 401 ||
              errRaw.indexOf("AUTHENTICATION_REQUIRED") >= 0 ||
              errRaw.indexOf("AUTHENTICATION_FAILED") >= 0 ||
              errRaw.indexOf("invalid_credentials") >= 0;
            ctx.toast(isCredErr ? t("settings.badCreds") : UI.formatError(res));
            ctx.renderApp();
            return;
          }
          if (prevLogin && prevLogin.toLowerCase() !== u.toLowerCase()) {
            ctx.resetAccountSession();
          }
          s.loggedIn = true;
          s.loginName = res.data.login_name || u;
          s.autoLogin = Boolean(res.data.auto_login);
          s.hasSavedPassword = Boolean(res.data.has_saved_password);
          s.loginPassDraft = "";
          s.certs = [];
          s.selectedCertId = "";
          s.detailKeyPath = "";
          ctx.applyProfile(res.data.profile);
          ctx.toast(t("settings.loggedInToast"));
          ctx.renderApp();
        });
      });
    };
    var scanCaBtn = document.getElementById("btnScanCaUrl");
    if (scanCaBtn) scanCaBtn.onclick = function () {
      UI.callHost("os.scan_qr").then(function (r) {
        if (!r.ok || !r.data || !r.data.text) {
          if (r && !r.ok) ctx.toast(UI.formatError(r));
          return;
        }
        s.caDownloadUrl = String(r.data.text).trim();
        caUrlEl.value = s.caDownloadUrl;
        collectAndSave().then(function () { ctx.renderApp(); });
      });
    };
    var pasteCaBtn = document.getElementById("btnPasteCaUrl");
    if (pasteCaBtn) pasteCaBtn.onclick = function () {
      UI.callHost("os.read_clipboard").then(function (r) {
        if (!r.ok) { ctx.toast(UI.formatError(r)); return; }
        var txt = (r.data && r.data.text) ? String(r.data.text).trim() : "";
        if (!txt) { ctx.toast(t("settings.pasteEmpty")); return; }
        s.caDownloadUrl = txt;
        caUrlEl.value = txt;
        ctx.toast(t("settings.pasteOk"));
        collectAndSave().then(function () { ctx.renderApp(); });
      });
    };
    document.getElementById("btnDlCa").onclick = function () {
      s.serverHost = document.getElementById("inpHost").value.trim();
      s.caDownloadUrl = caUrlEl.value.trim();
      var isEmployeeUrl = /\/api\/v1\/(certificates|auto-enroll\/ca)\//.test(s.caDownloadUrl);
      if (isEmployeeUrl && !s.loggedIn) {
        ctx.toast(t("settings.caNeedLogin"));
        return;
      }
      if (!s.caDownloadUrl && !s.serverHost) {
        ctx.toast(t("settings.needHostPort"));
        return;
      }
      s.busy = true; ctx.renderApp();
      collectAndSave().then(function () { return UI.callHost("ca.download"); }).then(function (res) {
        s.busy = false; ctx.renderApp();
        if (!res.ok) { ctx.toast(UI.formatError(res)); return; }
        ctx.openCaInstallModal(res.data);
      });
    };
    document.getElementById("btnImpCa").onclick = function () {
      UI.callHost("os.pick_file", { kind: "ca" }).then(function (pick) {
        if (!pick.ok || !pick.data.path) return;
        return UI.callHost("ca.import_file", { path: pick.data.path });
      }).then(function (res) {
        if (!res) return;
        if (!res.ok) { ctx.toast(UI.formatError(res)); return; }
        ctx.openCaInstallModal(res.data);
      });
    };
    var btnLogs = document.getElementById("btnLogs");
    if (btnLogs) btnLogs.onclick = function () { ctx.openLogsModal(); };
  }

  global.CisAppViews = global.CisAppViews || {};
  global.CisAppViews.renderAsPage = renderAsPage;
  global.CisAppViews.renderSettingsTab = renderSettingsTab;
})(window);
