/*
 * 中文模块说明：共享前端证书管理页面渲染模块（Tab 3 我的证书与证书详情页，已全面接入中英文 i18n）。
 */
(function (global) {
  "use strict";

  var UI = global.CisAppUI;

  /* 根据到期时间计算剩余天数 */
  function calcDaysLeft(notAfter) {
    if (!notAfter) return 0;
    var ts = Date.parse(notAfter);
    return isNaN(ts) ? 0 : Math.max(0, Math.ceil((ts - Date.now()) / 86400000));
  }

  /* 判断证书是否已超过有效期 */
  function isCertExpired(notAfter) {
    if (!notAfter) return false;
    var ts = Date.parse(notAfter);
    return !isNaN(ts) && ts < Date.now();
  }

  /* 结合服务端生命周期状态与到期时间计算证书实际展示状态 */
  function getEffectiveState(c) {
    var raw = String((c && c.lifecycle_state) || "ACTIVE").toUpperCase();
    if (raw === "REVOKED" || raw === "INVALID" || raw === "SUPERSEDED" || raw === "EXPIRED") {
      return raw;
    }
    if (isCertExpired(c && c.not_after)) return "EXPIRED";
    return raw;
  }

  /* 格式化终端平台显示名称 */
  function formatPlatformLabel(plat) {
    var p = String(plat || "").toUpperCase();
    if (p === "WINDOWS") return "Windows";
    if (p === "ANDROID") return "Android";
    if (p === "IOS") return "iOS";
    if (p === "WEB") return "Web";
    if (p === "CLI") return "CLI";
    return p;
  }

  /* 格式化私钥来源标签 */
  function formatKeySource(src, t) {
    var s = String(src || "").toUpperCase();
    if (s === "ENROLL") return t("src.enroll");
    if (s === "REKEY") return t("src.rekey");
    if (s === "RENEW") return t("src.renew");
    if (s === "SCAN_P10") return t("src.scanP10");
    if (s === "VOUCHER") return t("src.voucher");
    return s || t("src.localLedger");
  }

  /* 渲染证书状态徽章 */
  function renderStatusBadge(c, t) {
    var st = getEffectiveState(c);
    if (st === "REVOKED") return '<span class="badge badge-danger">' + UI.escapeHtml(t("status.revoked")) + '</span>';
    if (st === "EXPIRED") return '<span class="badge badge-danger">' + UI.escapeHtml(t("status.expired")) + '</span>';
    if (st === "INVALID") return '<span class="badge badge-danger">' + UI.escapeHtml(t("status.invalid")) + '</span>';
    if (st === "SUPERSEDED") return '<span class="badge badge-danger">' + UI.escapeHtml(t("status.superseded")) + '</span>';
    if (st !== "ACTIVE") return '<span class="badge badge-danger">' + UI.escapeHtml(st) + '</span>';
    if (calcDaysLeft(c && c.not_after) <= 30) {
      return '<span class="badge badge-warn">' + UI.escapeHtml(t("status.expiring")) + '</span>';
    }
    return '<span class="badge badge-ok">' + UI.escapeHtml(t("status.active")) + '</span>';
  }

  /* 渲染终端来源与本机私钥状态徽章 */
  function renderOriginBadge(c, t) {
    var lk = String((c && c.local_key_status) || "OTHER_DEVICE").toUpperCase();
    if (lk === "LOCAL_MATCHED") {
      return '<span class="badge badge-ok">' + UI.escapeHtml(t("status.local")) + '</span>';
    }
    if (lk === "LOCAL_KEY_MISSING") {
      return '<span class="badge badge-warn">' + UI.escapeHtml(t("status.localKeyMissing")) + '</span>';
    }
    var devName = (c && c.client_device_name) ? String(c.client_device_name).trim() : "";
    var plat = formatPlatformLabel(c && c.client_platform);
    var label = devName ? (plat ? (devName + " · " + plat) : devName) : (plat ? (t("common.otherDevice") + " · " + plat) : t("common.otherDevice"));
    return '<span class="badge badge-neutral origin-badge" title="' + UI.escapeHtml(label) + '">' + UI.escapeHtml(label) + '</span>';
  }

  /* 渲染单张证书卡片内容 */
  function renderCertCardInner(c, t) {
    var days = calcDaysLeft(c.not_after);
    var usageTxt = c.usage === "ENC" ? t("certs.usageEnc") : t("certs.usageSign");
    var tplLabel = UI.formatTemplateLabel(c.template_code);
    return '<div class="card-head">' +
        '<div style="display:flex;align-items:center;gap:6px;min-width:0;flex-wrap:wrap">' + renderStatusBadge(c, t) + renderOriginBadge(c, t) + '</div>' +
        '<span class="badge badge-neutral">' + UI.escapeHtml(tplLabel) + (c.protocol_role ? " · " + UI.escapeHtml(c.protocol_role) : "") + '</span>' +
      '</div>' +
      '<div class="card-head">' +
        '<div class="cert-card-meta"><div class="card-title">' + UI.escapeHtml(usageTxt) + '</div><div class="field-label">' + UI.escapeHtml(t("certs.network")) + ' ' + UI.escapeHtml(c.network_code || "-") + (c.device_uuid ? " · " + UI.escapeHtml(c.device_uuid) : "") + '</div></div>' +
        '<div style="text-align:right;flex-shrink:0">' + UI.renderOdometer(days, t("common.days")) + '<div class="field-label">' + UI.escapeHtml(t("certs.remaining")) + '</div></div>' +
      '</div>' +
      '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("certs.fp")) + '</span><span class="kv-v mono">' + UI.escapeHtml(c.pubkey_fingerprint || "-") + '</span></div>' +
      '<div class="card-head"><span class="field-label">' + UI.escapeHtml(t("certs.expiresAt")) + ' ' + UI.escapeHtml((c.not_after || "").slice(0, 10)) + '</span><button class="btn-ghost" data-open-cert="' + UI.escapeHtml(c.certificate_id) + '">' + UI.escapeHtml(t("certs.viewDetail")) + ' ' + UI.icon("chevronRight") + '</button></div>';
  }

  /* 稳定排序：将本机匹配私钥的证书置顶 */
  function sortLocalFirst(items) {
    var local = [];
    var other = [];
    items.forEach(function (c) {
      if (String(c.local_key_status || "").toUpperCase() === "LOCAL_MATCHED") local.push(c);
      else other.push(c);
    });
    return local.concat(other);
  }

  /* 渲染 Tab 3：我的证书 */
  function renderCertsTab(body, ctx) {
    var t = ctx.t;
    var s = ctx.state;
    var rawList = sortLocalFirst(s.certs || []);
    var localTotal = rawList.filter(function (c) {
      return String(c.local_key_status || "").toUpperCase() === "LOCAL_MATCHED";
    }).length;
    var allTotal = rawList.length;
    var scope = s.certScope === "ALL" ? "ALL" : "LOCAL";

    var scopedList = scope === "LOCAL"
      ? rawList.filter(function (c) { return String(c.local_key_status || "").toUpperCase() === "LOCAL_MATCHED"; })
      : rawList;

    var tplSet = [], roleSet = [];
    scopedList.forEach(function (c) {
      if (c.template_code && tplSet.indexOf(c.template_code) < 0) tplSet.push(c.template_code);
      if (c.protocol_role && roleSet.indexOf(c.protocol_role) < 0) roleSet.push(c.protocol_role);
    });
    if (s.certTplFilter !== "ALL" && tplSet.indexOf(s.certTplFilter) < 0) s.certTplFilter = "ALL";
    if (s.certRoleFilter !== "ALL" && roleSet.indexOf(s.certRoleFilter) < 0) s.certRoleFilter = "ALL";

    var list = scopedList.filter(function (c) {
      var okT = s.certTplFilter === "ALL" || c.template_code === s.certTplFilter;
      var okR = s.certRoleFilter === "ALL" || c.protocol_role === s.certRoleFilter;
      return okT && okR;
    });

    if (s.certIdx >= list.length) s.certIdx = 0;
    if (s.certIdx < 0) s.certIdx = Math.max(0, list.length - 1);

    var activeCnt = list.filter(function (c) { return getEffectiveState(c) === "ACTIVE"; }).length;
    var expCnt = list.filter(function (c) { return getEffectiveState(c) === "ACTIVE" && calcDaysLeft(c.not_after) <= 30; }).length;
    var firstLabel = t("certs.metricActive");
    var firstCount = activeCnt;
    if (s.certFilter === "REVOKED") {
      firstLabel = t("certs.metricRevoked");
      firstCount = list.filter(function (c) { return getEffectiveState(c) === "REVOKED"; }).length;
    } else if (s.certFilter === "EXPIRED") {
      firstLabel = t("certs.metricExpired");
      firstCount = list.filter(function (c) { return getEffectiveState(c) === "EXPIRED"; }).length;
    }

    var contextHtml =
      '<div class="context-bar">' +
        '<span>' + UI.escapeHtml(t("certs.accountCtx")) + '<strong>' + UI.escapeHtml(s.loginName || "-") + '</strong></span>' +
        '<span>' + UI.escapeHtml(t("certs.deviceCtx")) + '<strong>' + UI.escapeHtml(s.clientDeviceName || t("common.unnamedDevice")) + '</strong></span>' +
      '</div>';

    var scopeHtml =
      '<div class="segmented is-two" role="tablist" aria-label="' + UI.escapeHtml(t("certs.scopeAria")) + '">' +
        '<button type="button" class="seg-btn' + (scope === "LOCAL" ? " is-active" : "") + '" data-scope="LOCAL">' + UI.escapeHtml(t("certs.scopeLocal", { n: localTotal })) + '</button>' +
        '<button type="button" class="seg-btn' + (scope === "ALL" ? " is-active" : "") + '" data-scope="ALL">' + UI.escapeHtml(t("certs.scopeAll", { n: allTotal })) + '</button>' +
      '</div>';

    var metricsHtml =
      '<div class="metric-grid">' +
        '<div class="card metric-card"><span class="field-label">' + UI.escapeHtml(firstLabel) + '</span><div class="metric-val">' + UI.renderOdometer(firstCount, t("common.sheets")) + '</div></div>' +
        '<div class="card metric-card"><span class="field-label">' + UI.escapeHtml(t("certs.metricExpiring")) + '</span><div class="metric-val">' + UI.renderOdometer(expCnt, t("common.sheets")) + '</div></div>' +
      '</div>';

    var filterLabels = {
      ACTIVE: t("status.active"),
      REVOKED: t("status.revoked"),
      EXPIRED: t("status.expired"),
      ALL: t("common.all")
    };
    var filtersHtml =
      '<div class="filter-pills">' +
        ["ACTIVE", "REVOKED", "EXPIRED", "ALL"].map(function (k) {
          return '<button class="filter-pill' + (s.certFilter === k ? " is-active" : "") + '" data-cf="' + k + '">' + UI.escapeHtml(filterLabels[k]) + "</button>";
        }).join("") +
      '</div>' +
      '<div class="field-row">' +
        '<select class="select" id="selCertTpl" aria-label="' + UI.escapeHtml(t("certs.filterTplAria")) + '">' +
          '<option value="ALL">' + UI.escapeHtml(t("certs.allTemplates")) + '</option>' +
          tplSet.map(function (tp) {
            return '<option value="' + UI.escapeHtml(tp) + '"' + (s.certTplFilter === tp ? " selected" : "") + ">" + UI.escapeHtml(UI.formatTemplateLabel(tp)) + "</option>";
          }).join("") +
        '</select>' +
        '<select class="select" id="selCertRole" aria-label="' + UI.escapeHtml(t("certs.filterRoleAria")) + '">' +
          '<option value="ALL">' + UI.escapeHtml(t("certs.allRoles")) + '</option>' +
          roleSet.map(function (r) {
            return '<option value="' + UI.escapeHtml(r) + '"' + (s.certRoleFilter === r ? " selected" : "") + ">" + UI.escapeHtml(r) + "</option>";
          }).join("") +
        '</select>' +
      '</div>';

    var cardsHtml = "";
    if (s.busy) {
      cardsHtml = '<div class="card"><div class="field-label">' + UI.escapeHtml(t("certs.loading")) + '</div></div>';
    } else if (!list.length && scope === "LOCAL" && allTotal > 0) {
      cardsHtml =
        '<div class="card">' +
          '<div class="field-label">' + UI.escapeHtml(t("certs.emptyLocalWithAll", { n: allTotal })) + '</div>' +
          '<button type="button" class="btn btn-secondary btn-sm" id="btnSwitchAll">' + UI.escapeHtml(t("certs.viewAllBtn", { n: allTotal })) + '</button>' +
        '</div>';
    } else if (!list.length) {
      cardsHtml = '<div class="card"><div class="field-label">' + UI.escapeHtml(t("certs.empty")) + '</div></div>';
    } else if (list.length >= 2) {
      var rotated = [];
      for (var i = 0; i < Math.min(3, list.length); i++) rotated.push(list[(s.certIdx + i) % list.length]);
      cardsHtml =
        '<div class="cert-stack-wrap">' +
          '<div class="cert-stack" id="certStack">' +
            rotated.map(function (c, idx) {
              return '<div class="card stack-card" data-depth="' + idx + '" data-cert-id="' + UI.escapeHtml(c.certificate_id) + '">' + renderCertCardInner(c, t) + "</div>";
            }).join("") +
          '</div>' +
          '<div class="stack-pager">' +
            '<button type="button" class="pager-btn" id="btnPrevCard" aria-label="' + UI.escapeHtml(t("certs.prevAria")) + '">&lt;</button>' +
            '<button type="button" class="pager-btn mono" id="btnNextCard" aria-label="' + UI.escapeHtml(t("certs.nextAria")) + '">' + (s.certIdx + 1) + '/' + list.length + ' &gt;</button>' +
          '</div>' +
        '</div>';
    } else {
      cardsHtml = '<div class="card cert-item-card" data-open-cert="' + UI.escapeHtml(list[0].certificate_id) + '">' + renderCertCardInner(list[0], t) + '</div>';
    }

    body.innerHTML = contextHtml + scopeHtml + metricsHtml + filtersHtml + cardsHtml +
      '<div class="page-cta"><button class="btn btn-secondary btn-full" id="btnBottomAs">' + UI.icon("network") + ' ' + UI.escapeHtml(t("certs.asSyncBtn")) + '</button></div>';

    body.querySelectorAll("[data-scope]").forEach(function (b) {
      b.onclick = function () { s.certScope = b.getAttribute("data-scope"); s.certIdx = 0; ctx.renderApp(); };
    });
    var switchAllBtn = document.getElementById("btnSwitchAll");
    if (switchAllBtn) switchAllBtn.onclick = function () { s.certScope = "ALL"; s.certIdx = 0; ctx.renderApp(); };
    body.querySelectorAll("[data-cf]").forEach(function (b) {
      b.onclick = function () { s.certFilter = b.getAttribute("data-cf"); s.certIdx = 0; ctx.loadCerts(); };
    });
    document.getElementById("selCertTpl").onchange = function (ev) { s.certTplFilter = ev.target.value; s.certIdx = 0; ctx.renderApp(); };
    document.getElementById("selCertRole").onchange = function (ev) { s.certRoleFilter = ev.target.value; s.certIdx = 0; ctx.renderApp(); };
    body.querySelectorAll("[data-open-cert]").forEach(function (el) {
      el.onclick = function (ev) { ev.stopPropagation(); ctx.openCertDetail(el.getAttribute("data-open-cert")); };
    });
    document.getElementById("btnBottomAs").onclick = function () { s.subpage = "as-certs"; ctx.renderApp(); };

    var prevBtn = document.getElementById("btnPrevCard");
    if (prevBtn) prevBtn.onclick = function () { s.certIdx = (s.certIdx - 1 + list.length) % list.length; ctx.renderApp(); };
    var nextBtn = document.getElementById("btnNextCard");
    if (nextBtn) nextBtn.onclick = function () { s.certIdx = (s.certIdx + 1) % list.length; ctx.renderApp(); };
    var stackEl = document.getElementById("certStack");
    if (stackEl) {
      UI.mountCardStack(stackEl, function () {
        s.certIdx = (s.certIdx - 1 + list.length) % list.length;
        ctx.renderApp();
      }, function () {
        s.certIdx = (s.certIdx + 1) % list.length;
        ctx.renderApp();
      });
    }
  }

  /* 渲染详情页顶部的私钥状态横幅 */
  function renderDetailKeyBanner(c, t) {
    var lk = String((c && c.local_key_status) || "OTHER_DEVICE").toUpperCase();
    var originName = (c && c.client_device_name) ? String(c.client_device_name).trim() : "";
    var plat = formatPlatformLabel(c && c.client_platform);
    var originTxt = originName ? (plat ? (originName + " · " + plat) : originName) : (plat || t("common.unknownDevice"));
    if (lk === "LOCAL_MATCHED") {
      return '<div class="origin-banner is-ok">' + UI.escapeHtml(t("detail.bannerMatched", { src: formatKeySource(c.local_key_source, t) })) + '</div>';
    }
    if (lk === "LOCAL_KEY_MISSING") {
      return '<div class="origin-banner is-warn">' + UI.escapeHtml(t("detail.bannerMissing")) + '</div>';
    }
    var originPart = (originName || plat) ? t("detail.bannerOriginSep", { origin: originTxt }) : "";
    return '<div class="origin-banner is-neutral">' + UI.escapeHtml(t("detail.bannerOther", { origin: originPart })) + '</div>';
  }

  /* 渲染二级页 A：证书详情 / 导出 / 更新续期 */
  function renderCertDetail(body, ctx) {
    var t = ctx.t;
    var s = ctx.state;
    var c = (s.certs || []).find(function (x) { return x.certificate_id === s.selectedCertId; });
    if (!c) { s.subpage = null; ctx.renderApp(); return; }
    var isEnc = c.usage === "ENC";
    var lkMatched = String(c.local_key_status || "").toUpperCase() === "LOCAL_MATCHED";
    var hasUsableKey = lkMatched;
    var originName = (c.client_device_name || "").trim();
    var originPlat = formatPlatformLabel(c.client_platform);
    var originRow = originName || originPlat
      ? (originName ? originName : t("common.unknownDevice")) + (originPlat ? " · " + originPlat : "")
      : "-";

    body.innerHTML =
      renderDetailKeyBanner(c, t) +
      '<div class="card">' +
        '<div class="card-head"><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' + renderStatusBadge(c, t) + renderOriginBadge(c, t) + '</div><span class="badge badge-neutral">' + UI.escapeHtml(t("detail.usage", { usage: c.usage || "SIGN" })) + '</span></div>' +
        '<div class="kv-list">' +
          '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("detail.tplRole")) + '</span><span class="kv-v">' + UI.escapeHtml(UI.formatTemplateLabel(c.template_code)) + ' · ' + UI.escapeHtml(c.protocol_role || "REQ") + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("detail.network")) + '</span><span class="kv-v">' + UI.escapeHtml(c.network_code || "-") + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("detail.origin")) + '</span><span class="kv-v">' + UI.escapeHtml(originRow) + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("detail.serial")) + '</span><span class="kv-v mono">' + UI.escapeHtml((c.serial_hex || "-").slice(0, 20)) + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("detail.fp")) + '</span><span class="kv-v mono">' + UI.escapeHtml(c.pubkey_fingerprint || "-") + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("detail.validity")) + '</span><span class="kv-v">' + UI.escapeHtml((c.not_before || "").slice(0, 10)) + ' ~ ' + UI.escapeHtml((c.not_after || "").slice(0, 10)) + '</span></div>' +
        '</div>' +
      '</div>' +
      '<div class="section-label">' + UI.escapeHtml(t("detail.exportSection")) + '</div>' +
      '<div class="card">' +
        '<div class="radio-group is-row">' +
          '<button type="button" class="radio-option' + (s.detailBundleMode === "USER_AS" ? " is-checked" : "") + '" data-dbm="USER_AS"><span class="radio-dot"></span><span>' + UI.escapeHtml(t("bundle.userAs")) + '</span></button>' +
          '<button type="button" class="radio-option' + (s.detailBundleMode === "FULL" ? " is-checked" : "") + '" data-dbm="FULL"><span class="radio-dot"></span><span>' + UI.escapeHtml(t("bundle.full")) + '</span></button>' +
        '</div>' +
        '<div class="field-row" style="margin-top:8px">' +
          '<button class="btn btn-primary" id="btnExpP12"' + (s.busy || !hasUsableKey ? " disabled" : "") + '>' + UI.escapeHtml(t("detail.exportP12")) + '</button>' +
          '<button class="btn btn-secondary" id="btnExpPem"' + (s.busy ? " disabled" : "") + '>' + UI.escapeHtml(t("detail.exportPem")) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="section-label">' + UI.escapeHtml(t("detail.renewSection")) + '</div>' +
      '<div class="card">' +
        '<div class="switch-row">' +
          '<div class="switch-meta"><span class="switch-icon is-danger' + (s.renewWipeOld ? " is-on" : "") + '">' + UI.icon("alert") + '</span><div><div class="card-title">' + UI.escapeHtml(t("detail.wipeTitle")) + '</div><div class="field-label">' + UI.escapeHtml(isEnc ? t("detail.wipeDisabledEnc") : t("detail.wipeHint")) + '</div></div></div>' +
          '<button type="button" class="toggle-switch' + (s.renewWipeOld ? " is-on" : "") + (isEnc ? " is-disabled" : "") + '" id="swWipe" ' + (isEnc ? "disabled" : "") + '><span class="toggle-thumb"></span></button>' +
        '</div>' +
        '<div class="step-bar">' +
          '<div class="step-node' + (s.renewStep >= 1 ? " is-done" : "") + '">' + UI.escapeHtml(t("detail.step1")) + '</div>' +
          '<div class="step-node' + (s.renewStep >= 2 ? " is-done" : "") + '">' + UI.escapeHtml(t("detail.step2")) + '</div>' +
          '<div class="step-node' + (s.renewStep >= 3 ? " is-done" : "") + '">' + UI.escapeHtml(t("detail.step3")) + '</div>' +
        '</div>' +
        (s.renewResult ? '<div class="kv-row"><span class="kv-k">' + UI.escapeHtml(t("detail.renewResult")) + '</span><span class="kv-v mono">' + UI.escapeHtml(s.renewResult) + '</span></div>' : "") +
        '<button class="btn btn-primary btn-full" id="btnRenew"' + (c.lifecycle_state !== "ACTIVE" || s.busy || !hasUsableKey ? " disabled" : "") + '>' + UI.icon("refresh") + ' ' + UI.escapeHtml(s.busy ? t("detail.renewingBtn") : t("detail.renewBtn")) + '</button>' +
      '</div>';

    body.querySelectorAll("[data-dbm]").forEach(function (b) {
      b.onclick = function () { s.detailBundleMode = b.getAttribute("data-dbm"); ctx.renderApp(); };
    });
    var isWapi1Cert = /wapi[-_]?1|ecdsa[-_]?(192|custom)/i.test(String(c.template_code || ""));
    var expP12Btn = document.getElementById("btnExpP12");
    if (expP12Btn) expP12Btn.onclick = function () {
      var includeCa = (!isWapi1Cert && s.detailBundleMode === "FULL");
      var tip = isWapi1Cert ? t("export.p12TipWapi1") : (includeCa ? t("export.p12TipFull") : t("export.p12TipUserAs"));
      ctx.showModal(
        t("export.p12Title"),
        '<div class="field-label" style="margin-bottom:8px">' + UI.escapeHtml(tip) + '</div>' +
        '<div class="field"><label class="field-label" for="mP12Prof">' + UI.escapeHtml(t("export.profile")) + '</label>' +
          '<select class="select" id="mP12Prof">' +
            '<option value="GM" selected>' + UI.escapeHtml(t("export.profGm")) + '</option>' +
            '<option value="COMPAT">' + UI.escapeHtml(t("export.profCompat")) + '</option>' +
            '<option value="LEGACY">' + UI.escapeHtml(t("export.profLegacy")) + '</option>' +
            '<option value="LEGACY_RC2">' + UI.escapeHtml(t("export.profLegacyRc2")) + '</option>' +
          '</select>' +
        '</div>' +
        '<div class="field"><label class="field-label" for="mP12Pass">' + UI.escapeHtml(t("export.p12Pass")) + '</label><input class="input" id="mP12Pass" type="password" placeholder="' + UI.escapeHtml(t("export.p12PassPh")) + '" /></div>' +
        '<div class="field"><label class="field-label">' + UI.escapeHtml(t("export.dirLabel")) + '</label><div class="input-group"><input class="input mono" id="mExpDir" readonly value="' + UI.escapeHtml(s.exportDirDesc || "Download/CIS_Certs/") + '" /><button type="button" class="btn btn-secondary btn-sm" id="mPickDir">' + UI.escapeHtml(t("common.select")) + '</button></div></div>',
        '<button class="btn btn-secondary" id="mExpCancel">' + UI.escapeHtml(t("common.cancel")) + '</button><button class="btn btn-primary" id="mExpGo">' + UI.escapeHtml(t("common.confirmExport")) + '</button>'
      );
      document.getElementById("mExpCancel").onclick = ctx.closeModal;
      document.getElementById("mPickDir").onclick = function () {
        UI.callHost("os.pick_export_dir").then(function (r) {
          if (r.ok && r.data && r.data.tree_uri) {
            s.exportTreeUri = r.data.tree_uri;
            s.exportDirDesc = r.data.desc || t("export.pickedDir");
            var dEl = document.getElementById("mExpDir");
            if (dEl) dEl.value = s.exportDirDesc;
          }
        });
      };
      document.getElementById("mExpGo").onclick = function () {
        var pass = (document.getElementById("mP12Pass").value || "");
        var prof = document.getElementById("mP12Prof").value || "GM";
        if (!pass) { ctx.toast(t("export.p12NeedPass")); return; }
        ctx.closeModal();
        s.busy = true; ctx.renderApp();
        UI.callHost("certs.export_p12", {
          application_id: c.application_id,
          certificate_id: c.certificate_id || "",
          template_code: c.template_code || "",
          key_path: "",
          include_ca: includeCa,
          p12_profile: prof,
          p12_passphrase: pass,
          export_tree_uri: s.exportTreeUri || ""
        }).then(function (res) {
          s.busy = false;
          if (res.ok && res.data) {
            var fn = (res.data.files && res.data.files[0]) ? res.data.files[0] : "";
            ctx.toast(t("export.p12Done", { loc: res.data.location || "", file: fn }));
          } else {
            ctx.toast(UI.formatError(res));
          }
          ctx.renderApp();
        });
      };
    };
    var expPemBtn = document.getElementById("btnExpPem");
    if (expPemBtn) expPemBtn.onclick = function () {
      var includeCa = (!isWapi1Cert && s.detailBundleMode === "FULL");
      var modeHtml = !hasUsableKey
        ? '<div class="origin-banner is-warn" style="margin-bottom:8px">' + UI.escapeHtml(t("export.pemNoKeyWarn")) + '</div>'
        : '<div class="field-label" style="margin-bottom:8px">' + UI.escapeHtml(isWapi1Cert ? t("export.pemTipWapi1") : (includeCa ? t("export.pemTipFull") : t("export.pemTipUserAs"))) + '</div>';
      ctx.showModal(
        t("export.pemTitle"),
        modeHtml +
        '<div class="field"><label class="field-label">' + UI.escapeHtml(t("export.dirLabel")) + '</label><div class="input-group"><input class="input mono" id="mExpDir" readonly value="' + UI.escapeHtml(s.exportDirDesc || "Download/CIS_Certs/") + '" /><button type="button" class="btn btn-secondary btn-sm" id="mPickDir">' + UI.escapeHtml(t("common.select")) + '</button></div></div>',
        '<button class="btn btn-secondary" id="mExpCancel">' + UI.escapeHtml(t("common.cancel")) + '</button><button class="btn btn-primary" id="mExpGo">' + UI.escapeHtml(t("common.confirmExport")) + '</button>'
      );
      document.getElementById("mExpCancel").onclick = ctx.closeModal;
      document.getElementById("mPickDir").onclick = function () {
        UI.callHost("os.pick_export_dir").then(function (r) {
          if (r.ok && r.data && r.data.tree_uri) {
            s.exportTreeUri = r.data.tree_uri;
            s.exportDirDesc = r.data.desc || t("export.pickedDir");
            var dEl = document.getElementById("mExpDir");
            if (dEl) dEl.value = s.exportDirDesc;
          }
        });
      };
      document.getElementById("mExpGo").onclick = function () {
        ctx.closeModal();
        s.busy = true; ctx.renderApp();
        UI.callHost("certs.export_pem", {
          application_id: c.application_id,
          certificate_id: c.certificate_id || "",
          template_code: c.template_code || "",
          key_path: "",
          include_ca: (!isWapi1Cert && s.detailBundleMode === "FULL"),
          export_tree_uri: s.exportTreeUri || ""
        }).then(function (res) {
          s.busy = false;
          if (res.ok && res.data) {
            var cnt = res.data.files ? res.data.files.length : 0;
            ctx.toast(t("export.pemDone", { n: cnt, loc: res.data.location || "" }));
          } else {
            ctx.toast(UI.formatError(res));
          }
          ctx.renderApp();
        });
      };
    };
    var swWipe = document.getElementById("swWipe");
    if (swWipe && !isEnc) swWipe.onclick = function () { s.renewWipeOld = !s.renewWipeOld; ctx.renderApp(); };
    document.getElementById("btnRenew").onclick = function () {
      s.busy = true; s.renewStep = 1; ctx.renderApp();
      UI.callHost("certs.renew", {
        certificate_id: c.certificate_id,
        application_id: c.application_id || "",
        pubkey_fingerprint: c.pubkey_fingerprint || "",
        old_key_path: "",
        wipe_old_sign_key: !isEnc && s.renewWipeOld
      }).then(function (res) {
        s.busy = false;
        if (!res.ok) { s.renewStep = 0; ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
        s.renewStep = 3;
        s.renewResult = "action=" + res.data.action + " | new=" + (res.data.new_certificate_id || "").slice(0, 14) + "...";
        ctx.toast(t("detail.renewOk"));
        ctx.renderApp();
      });
    };
  }

  global.CisAppViews = global.CisAppViews || {};
  global.CisAppViews.renderCertsTab = renderCertsTab;
  global.CisAppViews.renderCertDetail = renderCertDetail;
})(window);
