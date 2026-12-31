/*
 * 中文模块说明：共享前端申领页面渲染模块（Tab 1 账号申领 + Tab 2 凭证申领，已全面接入中英文 i18n）。
 */
(function (global) {
  "use strict";

  var UI = global.CisAppUI;
  var MIN_DAYS = 1;
  var MAX_DAYS = 3650;
  var DEFAULT_DAYS = 90;

  /* 限制有效期在合法范围（默认 90 天） */
  function clampDays(val) {
    var n = parseInt(val, 10);
    return isNaN(n) ? DEFAULT_DAYS : Math.max(MIN_DAYS, Math.min(MAX_DAYS, n));
  }

  /* 生成新的防重复申请流水号 */
  function genReqSn() {
    var d = new Date();
    var p = function (n) { return (n < 10 ? "0" : "") + n; };
    return "APP-" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + "-" +
           Math.random().toString(36).slice(2, 6).toUpperCase();
  }

  /* 按当前申请类型筛选服务端已启用且匹配的模板列表 */
  function getCompatibleTemplates(templates, certType) {
    return (templates || []).filter(function (t) {
      return UI.getTemplateRoles(t, certType).length > 0;
    });
  }

  /* 渲染 Tab 1：账号申领 */
  function renderAccountTab(body, ctx) {
    var t = ctx.t;
    var s = ctx.state;
    var e = s.enroll;
    var allTpls = s.profile.templates || [];
    var compatTpls = getCompatibleTemplates(allTpls, e.certType);
    var activeTpl = compatTpls.find(function (x) { return x.template_code === e.template; }) || compatTpls[0] || null;
    if (activeTpl) e.template = activeTpl.template_code;

    var roles = activeTpl ? UI.getTemplateRoles(activeTpl, e.certType) : ["REQ", "AAC"];
    if (roles.indexOf(e.protocolRole) < 0) e.protocolRole = roles[0] || "REQ";

    var tplOpts = compatTpls.length
      ? compatTpls.map(function (x) {
          return '<option value="' + UI.escapeHtml(x.template_code) + '"' + (e.template === x.template_code ? " selected" : "") + ">" + UI.escapeHtml(UI.formatTemplateLabel(x)) + "</option>";
        }).join("")
      : '<option value="' + UI.escapeHtml(e.template || "") + '">' + UI.escapeHtml(s.loggedIn ? t("enroll.noTemplateLoggedIn") : t("enroll.noTemplateNeedLogin")) + "</option>";

    var roleOpts = roles.map(function (r) {
      var lbl = r === "REQ" ? t("role.req") : (r === "AAC" ? t("role.aac") : r);
      return '<option value="' + UI.escapeHtml(r) + '"' + (e.protocolRole === r ? " selected" : "") + ">" + UI.escapeHtml(lbl) + "</option>";
    }).join("");

    var devs = s.profile.devices || [];
    var devOpts = (e.certType === "PERSONAL" ? '<option value="">' + UI.escapeHtml(t("enroll.noBindManual")) + '</option>' : "") +
      devs.map(function (d) {
        var lbl = d.hostname ? (d.hostname + " (" + d.device_uuid + ")") : d.device_uuid;
        return '<option value="' + UI.escapeHtml(d.device_uuid) + '"' + (e.device === d.device_uuid ? " selected" : "") + ">" + UI.escapeHtml(lbl) + "</option>";
      }).join("");
    if (!devOpts) devOpts = '<option value="">' + UI.escapeHtml(t("enroll.noDevice")) + '</option>';

    var selectedDev = devs.find(function (d) { return d.device_uuid === e.device; });
    var netLocked = Boolean(selectedDev && selectedDev.network_code);
    if (netLocked) e.network = selectedDev.network_code;

    var nets = (s.profile.networks || []).filter(function (n) { return n.enabled !== false; });
    var netControl = "";
    if (nets.length > 0) {
      var netOpts = nets.map(function (n) {
        var lbl = n.network_name ? (n.network_name + " (" + n.network_code + ")") : n.network_code;
        return '<option value="' + UI.escapeHtml(n.network_code) + '"' + (e.network === n.network_code ? " selected" : "") + ">" + UI.escapeHtml(lbl) + "</option>";
      }).join("");
      netControl = '<select class="select" id="inpNet"' + (netLocked ? " disabled" : "") + ">" + netOpts + "</select>";
    } else {
      netControl = '<input class="input mono" id="inpNet" placeholder="' + UI.escapeHtml(t("enroll.networkPh")) + '" value="' + UI.escapeHtml(e.network) + '"' + (netLocked ? " readonly" : "") + " />";
    }

    body.innerHTML =
      '<div class="card card-form">' +
        '<div class="field"><span class="field-label">' + UI.escapeHtml(t("enroll.certType")) + '</span>' +
          '<div class="radio-group is-row">' +
            '<button type="button" class="radio-option' + (e.certType === "PERSONAL" ? " is-checked" : "") + '" data-ctype="PERSONAL"><span class="radio-dot"></span><span>' + UI.escapeHtml(t("enroll.personal")) + '</span></button>' +
            '<button type="button" class="radio-option' + (e.certType === "DEVICE" ? " is-checked" : "") + '" data-ctype="DEVICE"><span class="radio-dot"></span><span>' + UI.escapeHtml(t("enroll.device")) + '</span></button>' +
          '</div>' +
        '</div>' +
        '<div class="field-row">' +
          '<div class="field"><label class="field-label" for="selTpl">' + UI.escapeHtml(t("enroll.template")) + '</label><select class="select" id="selTpl">' + tplOpts + '</select></div>' +
          '<div class="field"><label class="field-label" for="selRole">' + UI.escapeHtml(t("enroll.protocolRole")) + '</label><select class="select" id="selRole">' + roleOpts + '</select></div>' +
        '</div>' +
        '<div class="field"><label class="field-label" for="selDev">' + UI.escapeHtml(e.certType === "DEVICE" ? t("enroll.bindDeviceReq") : t("enroll.bindDevice")) + '</label><select class="select" id="selDev">' + devOpts + '</select></div>' +
        '<div class="field"><label class="field-label" for="inpNet">' + UI.escapeHtml(netLocked ? t("enroll.networkLocked") : t("enroll.network")) + '</label>' + netControl + '</div>' +
        '<div class="field"><span class="field-label">' + UI.escapeHtml(t("enroll.bundleContent")) + '</span>' +
          '<div class="radio-group is-row">' +
            '<button type="button" class="radio-option' + (e.bundleMode === "USER_AS" ? " is-checked" : "") + '" data-bmode="USER_AS"><span class="radio-dot"></span><span>' + UI.escapeHtml(t("bundle.userAs")) + '</span></button>' +
            '<button type="button" class="radio-option' + (e.bundleMode === "FULL" ? " is-checked" : "") + '" data-bmode="FULL"><span class="radio-dot"></span><span>' + UI.escapeHtml(t("bundle.full")) + '</span></button>' +
          '</div>' +
        '</div>' +
        '<div class="field"><label class="field-label" for="inpDays">' + UI.escapeHtml(t("enroll.validity")) + '</label>' +
          '<div class="num-stepper">' +
            '<input class="num-stepper-input mono" id="inpDays" type="number" inputmode="numeric" min="' + MIN_DAYS + '" max="' + MAX_DAYS + '" value="' + e.validityDays + '" />' +
            '<span class="num-stepper-unit">' + UI.escapeHtml(t("common.days")) + '</span>' +
            '<div class="num-stepper-arrows">' +
              '<button type="button" class="num-arrow" id="btnDaysUp" aria-label="' + UI.escapeHtml(t("enroll.incAria")) + '">&#9650;</button>' +
              '<button type="button" class="num-arrow" id="btnDaysDown" aria-label="' + UI.escapeHtml(t("enroll.decAria")) + '">&#9660;</button>' +
            '</div>' +
          '</div>' +
        '</div>' +
        '<div>' +
          '<button type="button" class="accordion-trigger" id="btnAdv"><span>' + UI.escapeHtml(t("enroll.advanced")) + '</span><span class="icon-inline">' + UI.icon(e.advOpen ? "chevronDown" : "chevronRight") + '</span></button>' +
          '<div class="accordion-body" id="advBody"' + (e.advOpen ? "" : " hidden") + '>' +
            '<div class="field"><label class="field-label" for="inpSn">' + UI.escapeHtml(t("enroll.requestSn")) + '</label><div class="input-group"><input class="input mono" id="inpSn" value="' + UI.escapeHtml(e.requestSn) + '" /><button type="button" class="btn btn-secondary btn-sm" id="btnNewSn">' + UI.escapeHtml(t("common.refresh")) + '</button></div></div>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div class="page-cta">' +
        '<button type="button" class="btn btn-primary btn-full" id="btnEnroll"' + (s.busy ? " disabled" : "") + '>' + UI.icon("key") + ' ' + UI.escapeHtml(s.busy ? t("enroll.submitting") : t("enroll.submit")) + '</button>' +
      '</div>';

    body.querySelectorAll("[data-ctype]").forEach(function (b) {
      b.onclick = function () {
        e.certType = b.getAttribute("data-ctype");
        if (e.certType === "DEVICE" && !e.device && devs.length) e.device = devs[0].device_uuid;
        ctx.renderApp();
      };
    });
    document.getElementById("selTpl").onchange = function (ev) { e.template = ev.target.value; ctx.renderApp(); };
    document.getElementById("selRole").onchange = function (ev) { e.protocolRole = ev.target.value; };
    document.getElementById("selDev").onchange = function (ev) { e.device = ev.target.value; ctx.renderApp(); };
    var netEl = document.getElementById("inpNet");
    netEl.onchange = function (ev) { e.network = ev.target.value.trim(); };
    netEl.oninput = function (ev) { e.network = ev.target.value.trim(); };

    body.querySelectorAll("[data-bmode]").forEach(function (b) {
      b.onclick = function () { e.bundleMode = b.getAttribute("data-bmode"); ctx.renderApp(); };
    });

    var daysEl = document.getElementById("inpDays");
    function setDays(v) { e.validityDays = clampDays(v); daysEl.value = String(e.validityDays); }
    daysEl.onchange = function () { setDays(daysEl.value); };
    daysEl.onwheel = function (ev) { ev.preventDefault(); setDays(e.validityDays + (ev.deltaY < 0 ? (ev.shiftKey ? 30 : 1) : -(ev.shiftKey ? 30 : 1))); };
    document.getElementById("btnDaysUp").onclick = function (ev) { setDays(e.validityDays + (ev.shiftKey ? 30 : 1)); };
    document.getElementById("btnDaysDown").onclick = function (ev) { setDays(e.validityDays - (ev.shiftKey ? 30 : 1)); };

    document.getElementById("btnAdv").onclick = function () { e.advOpen = !e.advOpen; ctx.renderApp(); };
    document.getElementById("inpSn").oninput = function (ev) { e.requestSn = ev.target.value.trim(); };
    document.getElementById("btnNewSn").onclick = function () { e.requestSn = genReqSn(); ctx.renderApp(); };

    document.getElementById("btnEnroll").onclick = function () {
      if (!s.loggedIn) { ctx.goSettingsForLogin(t("enroll.needLoginToast")); return; }
      if (e.certType === "DEVICE" && !e.device) { ctx.toast(t("enroll.needDeviceToast")); return; }
      if (!e.template) { ctx.toast(t("enroll.needTplToast")); return; }
      if (!e.requestSn) e.requestSn = genReqSn();
      s.busy = true;
      ctx.renderApp();
      UI.callHost("enroll.submit", {
        template_code: e.template,
        algorithm_suite: activeTpl ? (activeTpl.algorithm || "") : "",
        protocol_role: e.protocolRole,
        certificate_type: e.certType,
        device_uuid: e.device,
        network_code: e.network,
        validity_days: e.validityDays,
        bundle_mode: e.bundleMode,
        request_sn: e.requestSn
      }).then(function (res) {
        s.busy = false;
        if (!res.ok) {
          if ((res.error_message || "").indexOf("idempotency_key_reused") >= 0) e.requestSn = genReqSn();
          if (res.http_status === 401) { s.loggedIn = false; ctx.goSettingsForLogin(t("settings.sessionExpired")); }
          else ctx.toast(UI.formatError(res));
          ctx.renderApp();
          return;
        }
        e.requestSn = genReqSn();
        ctx.renderApp();
        ctx.openEnrollResultModal(res.data);
      });
    };
  }

  /* 渲染凭证/扫码会话的只读摘要卡片 */
  function renderReadonlyMetaCard(meta, t) {
    if (!meta) return "";
    var ct = meta.certificate_type === "DEVICE" ? t("enroll.device") : t("enroll.personal");
    var tpl = UI.formatTemplateLabel(meta.template_code);
    return '<div class="card">' +
      '<div class="card-head"><span class="card-title">' + UI.escapeHtml(t("voucher.metaTitle")) + '</span><span class="badge badge-accent">' + UI.escapeHtml(meta.state || "ACTIVE") + '</span></div>' +
      '<div class="kv-list">' +
        '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("voucher.metaTypeRole")) + '</span><span class="kv-v">' + UI.escapeHtml(ct) + ' · ' + UI.escapeHtml(meta.protocol_role || "REQ") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("voucher.metaTemplate")) + '</span><span class="kv-v">' + UI.escapeHtml(tpl) + '</span></div>' +
        (meta.device_uuid ? '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("voucher.metaDevice")) + '</span><span class="kv-v mono">' + UI.escapeHtml(meta.device_uuid) + '</span></div>' : "") +
        (meta.label ? '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("voucher.metaLabel")) + '</span><span class="kv-v">' + UI.escapeHtml(meta.label) + '</span></div>' : "") +
        (meta.expires_at ? '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("voucher.metaExpires")) + '</span><span class="kv-v">' + UI.escapeHtml(String(meta.expires_at).slice(0, 16).replace("T", " ")) + '</span></div>' : "") +
      '</div></div>';
  }

  /* 渲染 Tab 2：凭证申领 */
  function renderVoucherTab(body, ctx) {
    var t = ctx.t;
    var s = ctx.state;
    var v = s.voucher;
    var segHtml =
      '<div class="segmented">' +
        '<button class="seg-btn' + (s.voucherSeg === "scan" ? " is-active" : "") + '" data-vseg="scan">' + UI.escapeHtml(t("voucher.segScan")) + '</button>' +
        '<button class="seg-btn' + (s.voucherSeg === "guest" ? " is-active" : "") + '" data-vseg="guest">' + UI.escapeHtml(t("voucher.segGuest")) + '</button>' +
        '<button class="seg-btn' + (s.voucherSeg === "test" ? " is-active" : "") + '" data-vseg="test">' + UI.escapeHtml(t("voucher.segTest")) + '</button>' +
      '</div>';

    var mobileScanBtn = function (id) {
      return UI.isMobile() ? '<button type="button" class="btn btn-secondary btn-sm" id="' + id + '">' + UI.icon("qr") + '</button>' : "";
    };
    var contentHtml = "";
    var ctaHtml = "";
    if (s.voucherSeg === "scan") {
      contentHtml =
        '<div class="card card-form">' +
          '<div class="field"><label class="field-label" for="inpScan">' + UI.escapeHtml(t("voucher.scanLabel")) + '</label><div class="input-group"><input class="input mono" id="inpScan" placeholder="' + UI.escapeHtml(UI.isMobile() ? t("voucher.scanPhMobile") : t("voucher.scanPhDesktop")) + '" value="" />' + mobileScanBtn("btnScanQr") + '<button type="button" class="btn btn-secondary btn-sm" id="btnScanMeta">' + UI.escapeHtml(t("voucher.parse")) + '</button></div></div>' +
        '</div>' +
        renderReadonlyMetaCard(v.scanMeta, t);
      if (v.scanResult) {
        contentHtml +=
          '<div class="card">' +
            '<div class="card-head"><span class="card-title">' + UI.escapeHtml(t("voucher.scanFpTitle")) + '</span><span class="badge badge-warn">' + UI.escapeHtml(v.scanResult.state) + '</span></div>' +
            '<div class="fp-box"><div class="fp-sub">' + UI.escapeHtml(t("voucher.scanFpSub")) + '</div><div class="fp-code">' + UI.escapeHtml(v.scanResult.pubkey_fp) + '</div><div class="fp-sub">' + UI.escapeHtml(t("voucher.scanFpHint")) + '</div></div>' +
          '</div>';
        ctaHtml =
          '<button class="btn btn-primary btn-full" id="btnPollScan"' + (s.busy ? " disabled" : "") + '>' + UI.icon("download") + ' ' + UI.escapeHtml(t("voucher.pollBtn")) + '</button>' +
          '<button class="btn btn-secondary btn-full" id="btnScanUpload"' + (s.busy ? " disabled" : "") + '>' + UI.icon("qr") + ' ' + UI.escapeHtml(t("voucher.reuploadBtn")) + '</button>';
      } else {
        if (!v.scanMeta) {
          contentHtml +=
            '<div class="card"><div class="card-title">' + UI.escapeHtml(t("voucher.guideTitle")) + '</div><div class="guide-list">' +
              '<div class="guide-item"><span class="guide-num">1</span><span>' + UI.escapeHtml(t("voucher.guide1")) + '</span></div>' +
              '<div class="guide-item"><span class="guide-num">2</span><span>' + UI.escapeHtml(t("voucher.guide2")) + '</span></div>' +
            '</div></div>';
        }
        ctaHtml = '<button class="btn btn-primary btn-full" id="btnScanUpload"' + (s.busy ? " disabled" : "") + '>' + UI.icon("qr") + ' ' + UI.escapeHtml(s.busy ? t("voucher.uploadingBtn") : t("voucher.uploadBtn")) + '</button>';
      }
    } else if (s.voucherSeg === "guest") {
      var p12Allowed = !v.guestMeta || v.guestMeta.allow_p12_once !== false;
      if (!p12Allowed) v.guestP12 = false;
      contentHtml =
        '<div class="card card-form">' +
          '<div class="field"><label class="field-label" for="inpGTok">' + UI.escapeHtml(t("voucher.guestLabel")) + '</label><div class="input-group"><input class="input mono" id="inpGTok" placeholder="' + UI.escapeHtml(UI.isMobile() ? t("voucher.guestPhMobile") : t("voucher.guestPhDesktop")) + '" value="" />' + mobileScanBtn("btnGuestQr") + '<button type="button" class="btn btn-secondary btn-sm" id="btnGuestMeta">' + UI.escapeHtml(t("voucher.parse")) + '</button></div></div>' +
          '<div class="field-row">' +
            '<div class="field"><label class="field-label" for="inpGCode">' + UI.escapeHtml(t("voucher.verifyCode")) + '</label><input class="input mono" id="inpGCode" inputmode="numeric" value="" /></div>' +
            '<div class="field"><label class="field-label" for="inpGL4">' + UI.escapeHtml(t("voucher.phoneLast4")) + '</label><input class="input mono" id="inpGL4" inputmode="numeric" value="" /></div>' +
          '</div>' +
          '<div class="switch-row">' +
            '<div class="switch-meta"><span class="switch-icon' + (v.guestP12 ? " is-on" : "") + '">' + UI.icon("lock") + '</span><div><div class="card-title">' + UI.escapeHtml(t("voucher.p12OnceTitle")) + '</div><div class="field-label">' + UI.escapeHtml(p12Allowed ? t("voucher.p12AllowedHint") : t("voucher.p12DeniedHint")) + '</div></div></div>' +
            '<button type="button" class="toggle-switch' + (v.guestP12 ? " is-on" : "") + (!p12Allowed ? " is-disabled" : "") + '" id="swGP12"' + (!p12Allowed ? " disabled" : "") + '><span class="toggle-thumb"></span></button>' +
          '</div>' +
          (v.guestP12 ? '<div class="field"><label class="field-label" for="inpGP12">' + UI.escapeHtml(t("voucher.p12PassLabel")) + '</label><input class="input" type="password" id="inpGP12" placeholder="' + UI.escapeHtml(t("voucher.p12PassPh")) + '" value="" /></div>' : "") +
        '</div>' +
        renderReadonlyMetaCard(v.guestMeta, t);
      ctaHtml = '<button class="btn btn-primary btn-full" id="btnRedeemGuest"' + (s.busy ? " disabled" : "") + '>' + UI.icon("shieldCheck") + ' ' + UI.escapeHtml(s.busy ? t("voucher.redeemingBtn") : t("voucher.redeemGuestBtn")) + '</button>';
    } else {
      contentHtml =
        '<div class="card card-form">' +
          '<div class="field"><label class="field-label" for="inpTTok">' + UI.escapeHtml(t("voucher.testLabel")) + '</label><div class="input-group"><input class="input mono" id="inpTTok" placeholder="' + UI.escapeHtml(UI.isMobile() ? t("voucher.testPhMobile") : t("voucher.testPhDesktop")) + '" value="" />' + mobileScanBtn("btnTestQr") + '<button type="button" class="btn btn-secondary btn-sm" id="btnTestMeta">' + UI.escapeHtml(t("voucher.parse")) + '</button></div></div>' +
          '<div class="field"><label class="field-label" for="inpTCode">' + UI.escapeHtml(t("voucher.testCode")) + '</label><input class="input mono" id="inpTCode" value="" /></div>' +
        '</div>' +
        renderReadonlyMetaCard(v.testMeta, t);
      ctaHtml = '<button class="btn btn-primary btn-full" id="btnRedeemTest"' + (s.busy ? " disabled" : "") + '>' + UI.icon("network") + ' ' + UI.escapeHtml(s.busy ? t("voucher.redeemingBtn") : t("voucher.redeemTestBtn")) + '</button>';
    }

    body.innerHTML = segHtml + contentHtml + '<div class="page-cta">' + ctaHtml + '</div>';
    body.querySelectorAll("[data-vseg]").forEach(function (b) {
      b.onclick = function () { s.voucherSeg = b.getAttribute("data-vseg"); ctx.renderApp(); };
    });

    function fetchMeta(action, input, onGot) {
      if (!s.serverUrl.trim()) { ctx.goSettingsForLogin(t("voucher.needServer")); return; }
      UI.callHost(action, { input: input }).then(function (res) {
        if (!res.ok) { ctx.toast(UI.formatError(res)); return; }
        var d = (res.data && res.data.data) ? res.data.data : res.data;
        onGot(d);
        ctx.renderApp();
      });
    }

    function startQrScan(onText) {
      UI.callHost("os.scan_qr").then(function (r) {
        if (!r.ok || !r.data || !r.data.text) {
          if (r.error_message && r.error_message !== "已取消") ctx.toast(UI.formatError(r));
          return;
        }
        onText(String(r.data.text).trim());
      });
    }

    if (s.voucherSeg === "scan") {
      var scanEl = document.getElementById("inpScan");
      scanEl.value = v.scanInput || "";
      scanEl.oninput = function (ev) { v.scanInput = ev.target.value; };
      var qrScanBtn = document.getElementById("btnScanQr");
      if (qrScanBtn) qrScanBtn.onclick = function () {
        startQrScan(function (txt) {
          v.scanInput = txt;
          ctx.renderApp();
          fetchMeta("voucher.scan_meta", v.scanInput, function (d) { v.scanMeta = d; ctx.toast(t("voucher.scanOk")); });
        });
      };
      document.getElementById("btnScanMeta").onclick = function () {
        fetchMeta("voucher.scan_meta", v.scanInput, function (d) { v.scanMeta = d; ctx.toast(t("voucher.scanMetaOk")); });
      };
      document.getElementById("btnScanUpload").onclick = function () {
        if (!s.serverUrl.trim()) { ctx.goSettingsForLogin(t("voucher.needServer")); return; }
        s.busy = true; ctx.renderApp();
        UI.callHost("voucher.scan_p10", { input: v.scanInput }).then(function (res) {
          s.busy = false;
          if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
          v.scanResult = res.data;
          ctx.toast(t("voucher.uploadOk"));
          ctx.renderApp();
        });
      };
      var pollBtn = document.getElementById("btnPollScan");
      if (pollBtn) pollBtn.onclick = function () {
        s.busy = true; ctx.renderApp();
        UI.callHost("voucher.poll_scan", { upload_token: v.scanResult.upload_token, download_ticket: v.scanResult.download_ticket }).then(function (res) {
          s.busy = false;
          if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
          v.scanResult.state = res.data.state || v.scanResult.state;
          ctx.toast(res.data.downloaded ? t("voucher.pollDownloaded") : t("voucher.pollState", { state: v.scanResult.state }));
          ctx.renderApp();
        });
      };
    } else if (s.voucherSeg === "guest") {
      var gTokEl = document.getElementById("inpGTok");
      gTokEl.value = v.guestToken || "";
      gTokEl.oninput = function (ev) { v.guestToken = ev.target.value; };
      var qrGuestBtn = document.getElementById("btnGuestQr");
      if (qrGuestBtn) qrGuestBtn.onclick = function () {
        startQrScan(function (txt) {
          v.guestToken = txt;
          ctx.renderApp();
          fetchMeta("voucher.voucher_meta", v.guestToken, function (d) { v.guestMeta = d; ctx.toast(t("voucher.scanOk")); });
        });
      };
      var gCodeEl = document.getElementById("inpGCode");
      var gL4El = document.getElementById("inpGL4");
      gCodeEl.value = v.guestCode || "";
      gL4El.value = v.guestLast4 || "";
      gCodeEl.oninput = function (ev) { v.guestCode = ev.target.value; };
      gL4El.oninput = function (ev) { v.guestLast4 = ev.target.value; };
      document.getElementById("btnGuestMeta").onclick = function () {
        fetchMeta("voucher.voucher_meta", v.guestToken, function (d) { v.guestMeta = d; ctx.toast(t("voucher.guestMetaOk")); });
      };
      var swG = document.getElementById("swGP12");
      if (swG && !swG.disabled) swG.onclick = function () { v.guestP12 = !v.guestP12; ctx.renderApp(); };
      var gp12 = document.getElementById("inpGP12");
      if (gp12) { gp12.value = v.guestP12Pass || ""; gp12.oninput = function (ev) { v.guestP12Pass = ev.target.value; }; }
      document.getElementById("btnRedeemGuest").onclick = function () {
        if (!s.serverUrl.trim()) { ctx.goSettingsForLogin(t("voucher.needServer")); return; }
        if (v.guestP12 && v.guestP12Pass.length < 8) { ctx.toast(t("voucher.p12PassShort")); return; }
        s.busy = true; ctx.renderApp();
        UI.callHost("voucher.redeem", {
          input: v.guestToken, verify_code: v.guestCode, phone_last4: v.guestLast4,
          use_p12: v.guestP12, p12_passphrase: v.guestP12Pass
        }).then(function (res) {
          s.busy = false; v.guestP12Pass = "";
          if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
          ctx.toast(t("voucher.guestDone", { dir: res.data.out_dir }));
          ctx.renderApp();
        });
      };
    } else {
      var tTokEl = document.getElementById("inpTTok");
      tTokEl.value = v.testToken || "";
      tTokEl.oninput = function (ev) { v.testToken = ev.target.value; };
      var qrTestBtn = document.getElementById("btnTestQr");
      if (qrTestBtn) qrTestBtn.onclick = function () {
        startQrScan(function (txt) {
          v.testToken = txt;
          ctx.renderApp();
          fetchMeta("voucher.voucher_meta", v.testToken, function (d) { v.testMeta = d; ctx.toast(t("voucher.scanOk")); });
        });
      };
      var tCodeEl = document.getElementById("inpTCode");
      tCodeEl.value = v.testCode || "";
      tCodeEl.oninput = function (ev) { v.testCode = ev.target.value; };
      document.getElementById("btnTestMeta").onclick = function () {
        fetchMeta("voucher.voucher_meta", v.testToken, function (d) { v.testMeta = d; ctx.toast(t("voucher.testMetaOk")); });
      };
      document.getElementById("btnRedeemTest").onclick = function () {
        if (!s.serverUrl.trim()) { ctx.goSettingsForLogin(t("voucher.needServer")); return; }
        s.busy = true; ctx.renderApp();
        UI.callHost("voucher.redeem", { input: v.testToken, verify_code: v.testCode, phone_last4: "", use_p12: false }).then(function (res) {
          s.busy = false;
          if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
          ctx.toast(t("voucher.testDone", { dir: res.data.out_dir }));
          ctx.renderApp();
        });
      };
    }
  }

  global.CisAppViews = global.CisAppViews || {};
  global.CisAppViews.renderAccountTab = renderAccountTab;
  global.CisAppViews.renderVoucherTab = renderVoucherTab;
})(window);
