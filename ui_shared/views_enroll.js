/*
 * 中文模块说明：正式版申领页面渲染模块（Tab 1 账号申领 + Tab 2 凭证申领）。
 * - Tab 1 去除重复登录提示卡，支持个人/设备证书、动态启用模板（规范大写）、协议角色、设备与网络分两行展示。
 * - Tab 2 保持仅作领证端，增加只读凭证/会话摘要卡片。
 */
(function (global) {
  "use strict";

  var UI = global.CisAppUI;
  var MIN_DAYS = 1;
  var MAX_DAYS = 3650;

  /* 限制有效期在合法范围 */
  function clampDays(val) {
    var n = parseInt(val, 10);
    return isNaN(n) ? 365 : Math.max(MIN_DAYS, Math.min(MAX_DAYS, n));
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

  /* 渲染 Tab 1：账号申领（无重复顶部登录卡，完整支持个人/设备、动态模板、REQ/AAC） */
  function renderAccountTab(body, ctx) {
    var s = ctx.state;
    var e = s.enroll;
    var allTpls = s.profile.templates || [];
    var compatTpls = getCompatibleTemplates(allTpls, e.certType);
    var activeTpl = compatTpls.find(function (t) { return t.template_code === e.template; }) || compatTpls[0] || null;
    if (activeTpl) e.template = activeTpl.template_code;

    var roles = activeTpl ? UI.getTemplateRoles(activeTpl, e.certType) : ["REQ", "AAC"];
    if (roles.indexOf(e.protocolRole) < 0) e.protocolRole = roles[0] || "REQ";

    var tplOpts = compatTpls.length
      ? compatTpls.map(function (t) {
          return '<option value="' + UI.escapeHtml(t.template_code) + '"' + (e.template === t.template_code ? " selected" : "") + ">" + UI.escapeHtml(UI.formatTemplateLabel(t)) + "</option>";
        }).join("")
      : '<option value="' + UI.escapeHtml(e.template || "") + '">' + (s.loggedIn ? "当前类型暂无已启用模板" : "请先在设置页登录同步模板") + "</option>";

    var roleOpts = roles.map(function (r) {
      var lbl = r === "REQ" ? "REQ（终端）" : (r === "AAC" ? "AAC（接入控制）" : r);
      return '<option value="' + UI.escapeHtml(r) + '"' + (e.protocolRole === r ? " selected" : "") + ">" + UI.escapeHtml(lbl) + "</option>";
    }).join("");

    var devs = s.profile.devices || [];
    var devOpts = (e.certType === "PERSONAL" ? '<option value="">不绑定设备（人工审核）</option>' : "") +
      devs.map(function (d) {
        var lbl = d.hostname ? (d.hostname + " (" + d.device_uuid + ")") : d.device_uuid;
        return '<option value="' + UI.escapeHtml(d.device_uuid) + '"' + (e.device === d.device_uuid ? " selected" : "") + ">" + UI.escapeHtml(lbl) + "</option>";
      }).join("");
    if (!devOpts) devOpts = '<option value="">当前账号无可用设备</option>';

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
      netControl = '<input class="input mono" id="inpNet" placeholder="登录后自动加载或输入网络编码" value="' + UI.escapeHtml(e.network) + '"' + (netLocked ? " readonly" : "") + " />";
    }

    body.innerHTML =
      '<div class="card card-form">' +
        '<div class="field"><span class="field-label">申请类型</span>' +
          '<div class="radio-group is-row">' +
            '<button type="button" class="radio-option' + (e.certType === "PERSONAL" ? " is-checked" : "") + '" data-ctype="PERSONAL"><span class="radio-dot"></span><span>个人证书</span></button>' +
            '<button type="button" class="radio-option' + (e.certType === "DEVICE" ? " is-checked" : "") + '" data-ctype="DEVICE"><span class="radio-dot"></span><span>设备证书</span></button>' +
          '</div>' +
        '</div>' +
        '<div class="field-row">' +
          '<div class="field"><label class="field-label" for="selTpl">证书模板</label><select class="select" id="selTpl">' + tplOpts + '</select></div>' +
          '<div class="field"><label class="field-label" for="selRole">协议角色</label><select class="select" id="selRole">' + roleOpts + '</select></div>' +
        '</div>' +
        '<div class="field"><label class="field-label" for="selDev">绑定设备' + (e.certType === "DEVICE" ? "（设备证书必选）" : "") + '</label><select class="select" id="selDev">' + devOpts + '</select></div>' +
        '<div class="field"><label class="field-label" for="inpNet">授权网络' + (netLocked ? "（已跟随绑定设备）" : "") + '</label>' + netControl + '</div>' +
        '<div class="field"><span class="field-label">证书包内容</span>' +
          '<div class="radio-group is-row">' +
            '<button type="button" class="radio-option' + (e.bundleMode === "USER_AS" ? " is-checked" : "") + '" data-bmode="USER_AS"><span class="radio-dot"></span><span>USER + AS（精简）</span></button>' +
            '<button type="button" class="radio-option' + (e.bundleMode === "FULL" ? " is-checked" : "") + '" data-bmode="FULL"><span class="radio-dot"></span><span>完整包（含 CA）</span></button>' +
          '</div>' +
        '</div>' +
        '<div class="field"><label class="field-label" for="inpDays">申请有效期</label>' +
          '<div class="num-stepper">' +
            '<input class="num-stepper-input mono" id="inpDays" type="number" inputmode="numeric" min="' + MIN_DAYS + '" max="' + MAX_DAYS + '" value="' + e.validityDays + '" />' +
            '<span class="num-stepper-unit">天</span>' +
            '<div class="num-stepper-arrows">' +
              '<button type="button" class="num-arrow" id="btnDaysUp" aria-label="增加">&#9650;</button>' +
              '<button type="button" class="num-arrow" id="btnDaysDown" aria-label="减少">&#9660;</button>' +
            '</div>' +
          '</div>' +
        '</div>' +
        '<div>' +
          '<button type="button" class="accordion-trigger" id="btnAdv"><span>高级选项</span><span class="icon-inline">' + UI.icon(e.advOpen ? "chevronDown" : "chevronRight") + '</span></button>' +
          '<div class="accordion-body" id="advBody"' + (e.advOpen ? "" : " hidden") + '>' +
            '<div class="field"><label class="field-label" for="inpSn">申请流水号（防重复提交）</label><div class="input-group"><input class="input mono" id="inpSn" value="' + UI.escapeHtml(e.requestSn) + '" /><button type="button" class="btn btn-secondary btn-sm" id="btnNewSn">刷新</button></div></div>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div class="page-cta">' +
        '<button type="button" class="btn btn-primary btn-full" id="btnEnroll"' + (s.busy ? " disabled" : "") + '>' + UI.icon("key") + (s.busy ? " 正在生成密钥并申领..." : " 生成密钥并一键申领") + '</button>' +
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
      if (!s.loggedIn) { ctx.goSettingsForLogin("请先在设置页登录目录账号"); return; }
      if (e.certType === "DEVICE" && !e.device) { ctx.toast("申领设备证书必须选择绑定设备"); return; }
      if (!e.template) { ctx.toast("当前没有可用的已启用证书模板"); return; }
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
          if (res.http_status === 401) { s.loggedIn = false; ctx.goSettingsForLogin("会话已过期，请在设置页重新登录"); }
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

  /* 渲染凭证/扫码会话的只读摘要卡片（参数由 PC 发码端锁定，App 领证端只读核对，全部字段强制转义） */
  function renderReadonlyMetaCard(meta) {
    if (!meta) return "";
    var ct = meta.certificate_type === "DEVICE" ? "设备证书" : "个人证书";
    var tpl = UI.formatTemplateLabel(meta.template_code);
    return '<div class="card">' +
      '<div class="card-head"><span class="card-title">凭证摘要（只读）</span><span class="badge badge-accent">' + UI.escapeHtml(meta.state || "ACTIVE") + '</span></div>' +
      '<div class="kv-list">' +
        '<div class="kv-row"><span class="kv-k">申请类型 / 角色</span><span class="kv-v">' + UI.escapeHtml(ct) + ' · ' + UI.escapeHtml(meta.protocol_role || "REQ") + '</span></div>' +
        '<div class="kv-row"><span class="kv-k">绑定模板</span><span class="kv-v">' + UI.escapeHtml(tpl) + '</span></div>' +
        (meta.device_uuid ? '<div class="kv-row"><span class="kv-k">关联设备</span><span class="kv-v mono">' + UI.escapeHtml(meta.device_uuid) + '</span></div>' : "") +
        (meta.label ? '<div class="kv-row"><span class="kv-k">目标标识</span><span class="kv-v">' + UI.escapeHtml(meta.label) + '</span></div>' : "") +
        (meta.expires_at ? '<div class="kv-row"><span class="kv-k">凭证过期</span><span class="kv-v">' + UI.escapeHtml(String(meta.expires_at).slice(0, 16).replace("T", " ")) + '</span></div>' : "") +
      '</div></div>';
  }

  /* 渲染 Tab 2：凭证申领（仅作领证端 + 只读摘要） */
  function renderVoucherTab(body, ctx) {
    var s = ctx.state;
    var v = s.voucher;
    var segHtml =
      '<div class="segmented">' +
        '<button class="seg-btn' + (s.voucherSeg === "scan" ? " is-active" : "") + '" data-vseg="scan">扫码 P10</button>' +
        '<button class="seg-btn' + (s.voucherSeg === "guest" ? " is-active" : "") + '" data-vseg="guest">访客领证</button>' +
        '<button class="seg-btn' + (s.voucherSeg === "test" ? " is-active" : "") + '" data-vseg="test">测试配网</button>' +
      '</div>';

    var mobileScanBtn = function (id) {
      return UI.isMobile() ? '<button type="button" class="btn btn-secondary btn-sm" id="' + id + '">' + UI.icon("qr") + '</button>' : "";
    };
    var contentHtml = "";
    var ctaHtml = "";
    if (s.voucherSeg === "scan") {
      contentHtml =
        '<div class="card card-form">' +
          '<div class="field"><label class="field-label" for="inpScan">PC 二维码链接或上传令牌（upload_token）</label><div class="input-group"><input class="input mono" id="inpScan" placeholder="' + (UI.isMobile() ? "扫码或粘贴二维码链接" : "粘贴 PC 端二维码链接或令牌") + '" value="" />' + mobileScanBtn("btnScanQr") + '<button type="button" class="btn btn-secondary btn-sm" id="btnScanMeta">识别</button></div></div>' +
        '</div>' +
        renderReadonlyMetaCard(v.scanMeta);
      if (v.scanResult) {
        contentHtml +=
          '<div class="card">' +
            '<div class="card-head"><span class="card-title">请在 PC 端核对短指纹</span><span class="badge badge-warn">' + UI.escapeHtml(v.scanResult.state) + '</span></div>' +
            '<div class="fp-box"><div class="fp-sub">SM3 公钥短指纹</div><div class="fp-code">' + UI.escapeHtml(v.scanResult.pubkey_fp) + '</div><div class="fp-sub">核对一致后在电脑端点击确认签发</div></div>' +
          '</div>';
        ctaHtml =
          '<button class="btn btn-primary btn-full" id="btnPollScan"' + (s.busy ? " disabled" : "") + '>' + UI.icon("download") + ' 查询签发状态并下载证书包</button>' +
          '<button class="btn btn-secondary btn-full" id="btnScanUpload"' + (s.busy ? " disabled" : "") + '>' + UI.icon("qr") + ' 重新上传 P10</button>';
      } else {
        if (!v.scanMeta) {
          contentHtml +=
            '<div class="card"><div class="card-title">领证说明</div><div class="guide-list">' +
              '<div class="guide-item"><span class="guide-num">1</span><span>申请类型、模板、角色与设备已在 PC 端发起时锁定，点「识别」可查看只读摘要。</span></div>' +
              '<div class="guide-item"><span class="guide-num">2</span><span>本机生成私钥并反向上传精简 P10，在 PC 端核对 8 位短指纹签发后即可下载。</span></div>' +
            '</div></div>';
        }
        ctaHtml = '<button class="btn btn-primary btn-full" id="btnScanUpload"' + (s.busy ? " disabled" : "") + '>' + UI.icon("qr") + (s.busy ? " 正在上传 P10..." : " 生成 P10 并反向上传") + '</button>';
      }
    } else if (s.voucherSeg === "guest") {
      var p12Allowed = !v.guestMeta || v.guestMeta.allow_p12_once !== false;
      if (!p12Allowed) v.guestP12 = false;
      contentHtml =
        '<div class="card card-form">' +
          '<div class="field"><label class="field-label" for="inpGTok">访客二维码链接或凭证令牌</label><div class="input-group"><input class="input mono" id="inpGTok" placeholder="' + (UI.isMobile() ? "扫码或粘贴访客凭证链接" : "粘贴担保人发出的凭证链接") + '" value="" />' + mobileScanBtn("btnGuestQr") + '<button type="button" class="btn btn-secondary btn-sm" id="btnGuestMeta">识别</button></div></div>' +
          '<div class="field-row">' +
            '<div class="field"><label class="field-label" for="inpGCode">6 位核验码</label><input class="input mono" id="inpGCode" inputmode="numeric" value="" /></div>' +
            '<div class="field"><label class="field-label" for="inpGL4">手机后 4 位</label><input class="input mono" id="inpGL4" inputmode="numeric" value="" /></div>' +
          '</div>' +
          '<div class="switch-row">' +
            '<div class="switch-meta"><span class="switch-icon' + (v.guestP12 ? " is-on" : "") + '">' + UI.icon("lock") + '</span><div><div class="card-title">托管 P12 交付（单次有效）</div><div class="field-label">' + (p12Allowed ? "关闭时本地生密钥传 P10" : "当前凭证仅允许 P10 模式") + '</div></div></div>' +
            '<button type="button" class="toggle-switch' + (v.guestP12 ? " is-on" : "") + (!p12Allowed ? " is-disabled" : "") + '" id="swGP12"' + (!p12Allowed ? " disabled" : "") + '><span class="toggle-thumb"></span></button>' +
          '</div>' +
          (v.guestP12 ? '<div class="field"><label class="field-label" for="inpGP12">现场设置 P12 保护口令</label><input class="input" type="password" id="inpGP12" placeholder="至少 8 位字母与数字" value="" /></div>' : "") +
        '</div>' +
        renderReadonlyMetaCard(v.guestMeta);
      ctaHtml = '<button class="btn btn-primary btn-full" id="btnRedeemGuest"' + (s.busy ? " disabled" : "") + '>' + UI.icon("shieldCheck") + (s.busy ? " 正在兑换..." : " 兑换并获取证书") + '</button>';
    } else {
      contentHtml =
        '<div class="card card-form">' +
          '<div class="field"><label class="field-label" for="inpTTok">配网二维码链接或凭证令牌</label><div class="input-group"><input class="input mono" id="inpTTok" placeholder="' + (UI.isMobile() ? "扫码或粘贴配网链接" : "粘贴责任人发出的配网链接") + '" value="" />' + mobileScanBtn("btnTestQr") + '<button type="button" class="btn btn-secondary btn-sm" id="btnTestMeta">识别</button></div></div>' +
          '<div class="field"><label class="field-label" for="inpTCode">测试设备配网码（XXXX-XXXX-XXXX）</label><input class="input mono" id="inpTCode" value="" /></div>' +
        '</div>' +
        renderReadonlyMetaCard(v.testMeta);
      ctaHtml = '<button class="btn btn-primary btn-full" id="btnRedeemTest"' + (s.busy ? " disabled" : "") + '>' + UI.icon("network") + (s.busy ? " 正在兑换..." : " 兑换配网证书包") + '</button>';
    }

    body.innerHTML = segHtml + contentHtml + '<div class="page-cta">' + ctaHtml + '</div>';
    body.querySelectorAll("[data-vseg]").forEach(function (b) {
      b.onclick = function () { s.voucherSeg = b.getAttribute("data-vseg"); ctx.renderApp(); };
    });

    function fetchMeta(action, input, onGot) {
      if (!s.serverUrl.trim()) { ctx.goSettingsForLogin("请先在设置页配置 CIS 服务器 IP 与端口"); return; }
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
          fetchMeta("voucher.scan_meta", v.scanInput, function (d) { v.scanMeta = d; ctx.toast("扫码识别成功"); });
        });
      };
      document.getElementById("btnScanMeta").onclick = function () {
        fetchMeta("voucher.scan_meta", v.scanInput, function (d) { v.scanMeta = d; ctx.toast("已读取扫码申请摘要"); });
      };
      document.getElementById("btnScanUpload").onclick = function () {
        if (!s.serverUrl.trim()) { ctx.goSettingsForLogin("请先在设置页配置 CIS 服务器"); return; }
        s.busy = true; ctx.renderApp();
        UI.callHost("voucher.scan_p10", { input: v.scanInput }).then(function (res) {
          s.busy = false;
          if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
          v.scanResult = res.data;
          ctx.toast("P10 上传成功，请在 PC 端核对短指纹");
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
          ctx.toast(res.data.downloaded ? "证书包已下载并完成公私钥验真" : ("当前状态：" + v.scanResult.state));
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
          fetchMeta("voucher.voucher_meta", v.guestToken, function (d) { v.guestMeta = d; ctx.toast("扫码识别成功"); });
        });
      };
      var gCodeEl = document.getElementById("inpGCode");
      var gL4El = document.getElementById("inpGL4");
      gCodeEl.value = v.guestCode || "";
      gL4El.value = v.guestLast4 || "";
      gCodeEl.oninput = function (ev) { v.guestCode = ev.target.value; };
      gL4El.oninput = function (ev) { v.guestLast4 = ev.target.value; };
      document.getElementById("btnGuestMeta").onclick = function () {
        fetchMeta("voucher.voucher_meta", v.guestToken, function (d) { v.guestMeta = d; ctx.toast("已读取访客凭证摘要"); });
      };
      var swG = document.getElementById("swGP12");
      if (swG && !swG.disabled) swG.onclick = function () { v.guestP12 = !v.guestP12; ctx.renderApp(); };
      var gp12 = document.getElementById("inpGP12");
      if (gp12) { gp12.value = v.guestP12Pass || ""; gp12.oninput = function (ev) { v.guestP12Pass = ev.target.value; }; }
      document.getElementById("btnRedeemGuest").onclick = function () {
        if (!s.serverUrl.trim()) { ctx.goSettingsForLogin("请先在设置页配置 CIS 服务器"); return; }
        if (v.guestP12 && v.guestP12Pass.length < 8) { ctx.toast("请设置至少 8 位 P12 保护口令"); return; }
        s.busy = true; ctx.renderApp();
        UI.callHost("voucher.redeem", {
          input: v.guestToken, verify_code: v.guestCode, phone_last4: v.guestLast4,
          use_p12: v.guestP12, p12_passphrase: v.guestP12Pass
        }).then(function (res) {
          s.busy = false; v.guestP12Pass = "";
          if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
          ctx.toast("访客证书已落盘至 " + res.data.out_dir);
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
          fetchMeta("voucher.voucher_meta", v.testToken, function (d) { v.testMeta = d; ctx.toast("扫码识别成功"); });
        });
      };
      var tCodeEl = document.getElementById("inpTCode");
      tCodeEl.value = v.testCode || "";
      tCodeEl.oninput = function (ev) { v.testCode = ev.target.value; };
      document.getElementById("btnTestMeta").onclick = function () {
        fetchMeta("voucher.voucher_meta", v.testToken, function (d) { v.testMeta = d; ctx.toast("已读取测试配网凭证摘要"); });
      };
      document.getElementById("btnRedeemTest").onclick = function () {
        if (!s.serverUrl.trim()) { ctx.goSettingsForLogin("请先在设置页配置 CIS 服务器"); return; }
        s.busy = true; ctx.renderApp();
        UI.callHost("voucher.redeem", { input: v.testToken, verify_code: v.testCode, phone_last4: "", use_p12: false }).then(function (res) {
          s.busy = false;
          if (!res.ok) { ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
          ctx.toast("测试设备证书包已下载至 " + res.data.out_dir);
          ctx.renderApp();
        });
      };
    }
  }

  global.CisAppViews = global.CisAppViews || {};
  global.CisAppViews.renderAccountTab = renderAccountTab;
  global.CisAppViews.renderVoucherTab = renderVoucherTab;
})(window);
