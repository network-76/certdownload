/*
 * 中文模块说明：WebView2 异步桥接封装、统一 SVG 图标集、机械滚轮与堆叠抽拉手势组件。
 */
(function (global) {
  "use strict";

  var pending = {};
  var seq = 1;

  /* 识别当前宿主平台（Windows WebView2 / Android WebView / iOS WKWebView） */
  function isAndroid() {
    return Boolean(global.CisAndroidBridge && typeof global.CisAndroidBridge.postMessage === "function");
  }
  function isIos() {
    return Boolean(global.webkit && global.webkit.messageHandlers && global.webkit.messageHandlers.cisBridge);
  }
  function isMobile() {
    return isAndroid() || isIos();
  }

  /* 统一处理各平台宿主回推的异步 JSON 响应并兑现对应 Promise */
  function receiveHostMessage(raw) {
    var msg = typeof raw === "string" ? JSON.parse(raw) : raw;
    if (!msg || !msg.req_id || !pending[msg.req_id]) return;
    var cb = pending[msg.req_id];
    delete pending[msg.req_id];
    cb.resolve(msg);
  }
  global.__cisReceiveHostMessage = receiveHostMessage;

  /* 监听 Windows WebView2 宿主通过 PostWebMessageAsJson 回传的响应 */
  if (global.chrome && global.chrome.webview) {
    global.chrome.webview.addEventListener("message", function (ev) {
      receiveHostMessage(ev.data);
    });
  }

  /* 向原生宿主（Win32 / Android / iOS）发送异步 JSON 指令 */
  function callHost(action, payload) {
    return new Promise(function (resolve) {
      var id = "r-" + (seq++);
      var req = Object.assign({ req_id: id, action: action }, payload || {});
      if (global.chrome && global.chrome.webview) {
        pending[id] = { resolve: resolve };
        global.chrome.webview.postMessage(req);
        return;
      }
      if (isAndroid()) {
        pending[id] = { resolve: resolve };
        global.CisAndroidBridge.postMessage(JSON.stringify(req));
        return;
      }
      if (isIos()) {
        pending[id] = { resolve: resolve };
        global.webkit.messageHandlers.cisBridge.postMessage(req);
        return;
      }
      resolve({ ok: false, code: -1, http_status: 0, data: {}, error_message: "未运行在受支持的原生宿主环境中" });
    });
  }

  /* 将底层错误码/WinHTTP 错误转译为友好的中文操作提示 */
  function formatError(res) {
    if (!res) return "未知错误";
    var raw = res.error_message || "";
    if (raw.indexOf("idempotency_key_reused") >= 0) return "申请流水号与历史申请冲突，已自动刷新，请重新提交";
    if (raw.indexOf("network_required") >= 0) return "当前账号已授权多个网络，请显式选择授权网络编码";
    if (raw.indexOf("network_unauthorized") >= 0) return "目标网络未授权或已停用，请联系管理员";
    if (raw.indexOf("not_in_window") >= 0) return "该证书尚未进入提前换证窗口或仍在冷静期内";
    if (raw.indexOf("AUTO_ENROLL_DISABLED") >= 0) return "服务端未启用自动下载/自动申领服务，请管理员前往控制台开启";
    if (raw.indexOf("RATE_LIMITED") >= 0 || res.http_status === 429) return "请求过于频繁，请稍后再试";
    if (raw.indexOf("AUTHENTICATION_REQUIRED") >= 0 || res.http_status === 401) return "登录会话已过期，请重新登录";
    if (raw.indexOf("GLE=12175") >= 0 || raw.indexOf("GLE=12045") >= 0 || raw.indexOf("GLE=12038") >= 0 ||
        raw.indexOf("SSLHandshakeException") >= 0 || raw.indexOf("CertPathValidatorException") >= 0 ||
        raw.indexOf("Trust anchor") >= 0 || raw.indexOf("SSLPeerUnverifiedException") >= 0) {
      return "HTTPS 证书校验未通过，请前往「设置」安装 HTTPS 私有根 CA 或开启联调测试开关";
    }
    if (raw.indexOf("crypto.wapi.") >= 0) return "CSR 密钥算法与 WAPI1.0 模板不匹配，请重试或检查模板配置";
    if (raw.indexOf("GLE=12029") >= 0 || raw.indexOf("ConnectException") >= 0 ||
        raw.indexOf("UnknownHostException") >= 0 || raw.indexOf("SocketTimeoutException") >= 0) {
      return "无法连接到服务器，请检查 CIS 地址、端口与网络连通性";
    }
    return raw || ("操作失败 (code=" + res.code + ")");
  }

  /* 统一 24x24 线性 SVG 图标库 */
  var ICONS = {
    userShield: '<path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/><circle cx="12" cy="10" r="2.2"/><path d="M8.8 15.5c.7-1.4 1.9-2.1 3.2-2.1s2.5.7 3.2 2.1"/>',
    qr: '<rect x="3" y="3" width="7" height="7" rx="1.2"/><rect x="14" y="3" width="7" height="7" rx="1.2"/><rect x="3" y="14" width="7" height="7" rx="1.2"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM18 14h3M14 19v2"/>',
    cert: '<rect x="4" y="3" width="16" height="14" rx="2"/><path d="M8 8h8M8 12h5"/><circle cx="15.5" cy="17.5" r="2.5"/><path d="M14 19.6V22l1.5-1 1.5 1v-2.4"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3H9a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8V9c.2.7.8 1.1 1.5 1.1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z"/>',
    back: '<path d="M15 18l-6-6 6-6"/>',
    refresh: '<path d="M20 11a8 8 0 1 0 2 5.3M20 4v7h-7"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    shieldCheck: '<path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
    download: '<path d="M12 3v12M7 10l5 5 5-5M4 20h16"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>',
    log: '<path d="M5 4h14a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z"/><path d="M8 9h8M8 13h8M8 17h5"/>',
    key: '<circle cx="8.5" cy="15.5" r="3.5"/><path d="M11.2 13L20 4M16 8l2.5 2.5M18.5 5.5L21 8"/>',
    close: '<path d="M18 6L6 18M6 6l12 12"/>',
    chevronRight: '<path d="M9 6l6 6-6 6"/>',
    chevronDown: '<path d="M6 9l6 6 6-6"/>',
    alert: '<path d="M12 3L2.5 19.5h19L12 3z"/><path d="M12 9v4.5M12 16.8h.01"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    network: '<circle cx="12" cy="5" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M12 7.5V12m0 0l-4.6 4.2M12 12l4.6 4.2"/>'
  };

  /* 生成标准 SVG 字符串 */
  function icon(name) {
    var body = ICONS[name] || ICONS.cert;
    return '<svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + "</svg>";
  }

  /* 统一 HTML 特殊字符转义（覆盖文本与双/单引号属性上下文，防范 DOM XSS） */
  function escapeHtml(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /* 渲染机械滚轮数字计数器 */
  function renderOdometer(value, unit, id) {
    var str = String(Math.max(0, Math.round(Number(value) || 0)));
    var digitsHtml = "";
    for (var i = 0; i < str.length; i++) {
      var d = parseInt(str.charAt(i), 10) || 0;
      var strip = "";
      for (var n = 0; n <= 9; n++) strip += "<span>" + n + "</span>";
      digitsHtml += '<span class="odo-digit"><span class="odo-strip" style="transform:translateY(calc(-' + d + ' * var(--odo-h)))">' + strip + "</span></span>";
    }
    return '<span class="odo-wrap"' + (id ? ' id="' + escapeHtml(id) + '"' : "") + ">" + digitsHtml + (unit ? '<span class="odo-unit">' + escapeHtml(unit) + "</span>" : "") + "</span>";
  }

  /* 绑定堆叠卡片抽拉手势：向上拖够阈值展开详情，向下拖够切换下一张 */
  function mountCardStack(stackEl, onOpenDetail, onCycleNext) {
    if (!stackEl) return;
    var topCard = stackEl.querySelector('.stack-card[data-depth="0"]');
    var midCard = stackEl.querySelector('.stack-card[data-depth="1"]');
    var backCard = stackEl.querySelector('.stack-card[data-depth="2"]');
    if (!topCard) return;

    var startY = 0, startX = 0, dy = 0, dx = 0, active = false;
    var threshold = 68;

    function resetCards() {
      topCard.classList.remove("is-dragging");
      topCard.style.transform = "";
      if (midCard) midCard.style.transform = "";
      if (backCard) backCard.style.transform = "";
    }

    topCard.addEventListener("pointerdown", function (e) {
      if (e.target.closest("button")) return;
      active = true;
      startY = e.clientY;
      startX = e.clientX;
      dy = 0;
      dx = 0;
      topCard.classList.add("is-dragging");
      topCard.setPointerCapture(e.pointerId);
    });

    topCard.addEventListener("pointermove", function (e) {
      if (!active) return;
      dy = e.clientY - startY;
      dx = e.clientX - startX;
      var pull = Math.max(-110, Math.min(110, dy));
      var progress = Math.min(1, Math.abs(pull) / threshold);
      topCard.style.transform = "translate3d(" + (dx * 0.16) + "px," + pull + "px,0) scale(" + (1 + progress * 0.015) + ")";
      if (midCard) midCard.style.transform = "translateY(" + (14 + progress * 10) + "px) scale(" + (0.945 - progress * 0.015) + ")";
      if (backCard) backCard.style.transform = "translateY(" + (28 + progress * 14) + "px) scale(" + (0.89 - progress * 0.015) + ")";
    });

    function finish() {
      if (!active) return;
      active = false;
      var certId = topCard.getAttribute("data-cert-id");
      resetCards();
      if (dy <= -threshold && onOpenDetail) onOpenDetail(certId);
      else if (dy >= threshold && onCycleNext) onCycleNext();
    }
    topCard.addEventListener("pointerup", finish);
    topCard.addEventListener("pointercancel", finish);
  }

  /* 将模板代码或名称规范化为大写简洁展示名（不暴露算法，如 wapi-2.0 -> WAPI2.0） */
  function formatTemplateLabel(codeOrObj) {
    var code = typeof codeOrObj === "string"
      ? codeOrObj
      : ((codeOrObj && (codeOrObj.template_code || codeOrObj.template_name)) || "");
    var raw = String(code || "").trim();
    if (!raw) return "-";
    var low = raw.toLowerCase();
    if (low === "wapi-2.0" || low === "wapi2.0" || low === "wapi_2_0" || low.indexOf("wapi 2.0") >= 0) return "WAPI2.0";
    if (low === "wapi-1.0" || low === "wapi1.0" || low === "wapi_1_0" || low.indexOf("wapi 1.0") >= 0) return "WAPI1.0";
    if (low === "macsec-sm2") return "MACSec";
    if (low === "ipsec-sm2") return "IPSec";
    if (low === "hufu-general-sm2") return "HUFU通用";
    var clean = raw.replace(/（[^）]*）|\([^)]*\)/g, "").replace(/证书模板/g, "").replace(/\s+/g, "").trim();
    return clean ? clean.toUpperCase() : raw.toUpperCase();
  }

  /* 从模板对象的 applicable_scopes 解析在指定申请类型下可用的协议角色列表 */
  function getTemplateRoles(tpl, certType) {
    var scopes = (tpl && Array.isArray(tpl.applicable_scopes)) ? tpl.applicable_scopes : [];
    var roles = [];
    var ct = String(certType || "PERSONAL").toUpperCase();
    scopes.forEach(function (sc) {
      var parts = String(sc).split(":");
      if (parts.length === 2 && parts[0].toUpperCase() === ct) {
        var r = parts[1].toUpperCase();
        if (r && r !== "AS" && roles.indexOf(r) < 0) roles.push(r);
      }
    });
    if (!roles.length && tpl && tpl.protocol_role && tpl.protocol_role !== "AS") {
      if (!tpl.certificate_type || tpl.certificate_type.toUpperCase() === ct) {
        roles.push(tpl.protocol_role.toUpperCase());
      }
    }
    return roles;
  }

  global.CisAppUI = {
    isAndroid: isAndroid,
    isIos: isIos,
    isMobile: isMobile,
    escapeHtml: escapeHtml,
    callHost: callHost,
    formatError: formatError,
    formatTemplateLabel: formatTemplateLabel,
    getTemplateRoles: getTemplateRoles,
    icon: icon,
    renderOdometer: renderOdometer,
    mountCardStack: mountCardStack
  };
})(window);

