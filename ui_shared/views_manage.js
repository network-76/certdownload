/*
 * 中文模块说明：正式版管理页面渲染模块（Tab 3 我的证书、证书详情、AS 证书、Tab 4 设置与登录合并）。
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

  /* 渲染单张证书卡片内容（模板名称大写规范展示，全部外部字段强制 HTML 转义） */
  function renderCertCardInner(c, showHandle) {
    var days = calcDaysLeft(c.not_after);
    var st = c.lifecycle_state || "ACTIVE";
    var stBadge = st !== "ACTIVE"
      ? '<span class="badge badge-danger">' + UI.escapeHtml(st) + '</span>'
      : (days <= 30 ? '<span class="badge badge-warn">即将到期</span>' : '<span class="badge badge-ok">有效 ACTIVE</span>');
    var usageTxt = c.usage === "ENC" ? "加密证书（ENC）" : "签名证书（SIGN）";
    var tplLabel = UI.formatTemplateLabel(c.template_code);
    return (showHandle ? '<div class="drag-handle"></div>' : "") +
      '<div class="card-head">' + stBadge + '<span class="badge badge-neutral">' + UI.escapeHtml(tplLabel) + (c.protocol_role ? " · " + UI.escapeHtml(c.protocol_role) : "") + '</span></div>' +
      '<div class="card-head">' +
        '<div class="cert-card-meta"><div class="card-title">' + usageTxt + '</div><div class="field-label">网络 ' + UI.escapeHtml(c.network_code || "-") + (c.device_uuid ? " · " + UI.escapeHtml(c.device_uuid) : "") + '</div></div>' +
        '<div style="text-align:right;flex-shrink:0">' + UI.renderOdometer(days, "天") + '<div class="field-label">剩余有效</div></div>' +
      '</div>' +
      '<div class="kv-row"><span class="kv-k">短指纹</span><span class="kv-v mono">' + UI.escapeHtml(c.pubkey_fingerprint || "-") + '</span></div>' +
      '<div class="card-head"><span class="field-label">到期 ' + UI.escapeHtml((c.not_after || "").slice(0, 10)) + '</span><button class="btn-ghost" data-open-cert="' + UI.escapeHtml(c.certificate_id) + '">查看详情 ' + UI.icon("chevronRight") + '</button></div>';
  }

  /* 渲染 Tab 3：我的证书（增加协议与角色双下拉筛选，翻页改为 < 与 1/N >） */
  function renderCertsTab(body, ctx) {
    var s = ctx.state;
    var rawList = s.certs || [];

    var tplSet = [], roleSet = [];
    rawList.forEach(function (c) {
      if (c.template_code && tplSet.indexOf(c.template_code) < 0) tplSet.push(c.template_code);
      if (c.protocol_role && roleSet.indexOf(c.protocol_role) < 0) roleSet.push(c.protocol_role);
    });
    if (s.certTplFilter !== "ALL" && tplSet.indexOf(s.certTplFilter) < 0) s.certTplFilter = "ALL";
    if (s.certRoleFilter !== "ALL" && roleSet.indexOf(s.certRoleFilter) < 0) s.certRoleFilter = "ALL";

    var list = rawList.filter(function (c) {
      var okT = s.certTplFilter === "ALL" || c.template_code === s.certTplFilter;
      var okR = s.certRoleFilter === "ALL" || c.protocol_role === s.certRoleFilter;
      return okT && okR;
    });

    if (s.certIdx >= list.length) s.certIdx = 0;
    if (s.certIdx < 0) s.certIdx = Math.max(0, list.length - 1);

    var activeCnt = list.filter(function (c) { return c.lifecycle_state === "ACTIVE"; }).length;
    var expCnt = list.filter(function (c) { return c.lifecycle_state === "ACTIVE" && calcDaysLeft(c.not_after) <= 30; }).length;

    var metricsHtml =
      '<div class="metric-grid">' +
        '<div class="card metric-card"><span class="field-label">当前列表有效</span><div class="metric-val">' + UI.renderOdometer(activeCnt, "张") + '</div></div>' +
        '<div class="card metric-card"><span class="field-label">30 天内到期</span><div class="metric-val">' + UI.renderOdometer(expCnt, "张") + '</div></div>' +
      '</div>';

    var filtersHtml =
      '<div class="filter-pills">' +
        ["ACTIVE", "REVOKED", "EXPIRED", "ALL"].map(function (k) {
          var lbl = k === "ACTIVE" ? "有效" : (k === "REVOKED" ? "已吊销" : (k === "EXPIRED" ? "已过期" : "全部"));
          return '<button class="filter-pill' + (s.certFilter === k ? " is-active" : "") + '" data-cf="' + k + '">' + lbl + "</button>";
        }).join("") +
      '</div>' +
      '<div class="field-row">' +
        '<select class="select" id="selCertTpl" aria-label="按协议筛选">' +
          '<option value="ALL">全部协议</option>' +
          tplSet.map(function (t) {
            return '<option value="' + UI.escapeHtml(t) + '"' + (s.certTplFilter === t ? " selected" : "") + ">" + UI.escapeHtml(UI.formatTemplateLabel(t)) + "</option>";
          }).join("") +
        '</select>' +
        '<select class="select" id="selCertRole" aria-label="按角色筛选">' +
          '<option value="ALL">全部角色</option>' +
          roleSet.map(function (r) {
            return '<option value="' + UI.escapeHtml(r) + '"' + (s.certRoleFilter === r ? " selected" : "") + ">" + UI.escapeHtml(r) + "</option>";
          }).join("") +
        '</select>' +
      '</div>';

    var cardsHtml = "";
    if (s.busy) {
      cardsHtml = '<div class="card"><div class="field-label">正在从 CIS 服务器拉取证书列表...</div></div>';
    } else if (!list.length) {
      cardsHtml = '<div class="card"><div class="field-label">当前筛选条件下暂无已签发证书。</div></div>';
    } else if (list.length >= 2) {
      var rotated = [];
      for (var i = 0; i < Math.min(3, list.length); i++) {
        rotated.push(list[(s.certIdx + i) % list.length]);
      }
      cardsHtml =
        '<div class="cert-stack-wrap">' +
          '<div class="stack-hint">向上抽拉顶部卡片展开详情 · 向下抽拉切换下一张</div>' +
          '<div class="cert-stack" id="certStack">' +
            rotated.map(function (c, idx) {
              return '<div class="card stack-card" data-depth="' + idx + '" data-cert-id="' + UI.escapeHtml(c.certificate_id) + '">' + renderCertCardInner(c, idx === 0) + "</div>";
            }).join("") +
          '</div>' +
          '<div class="stack-pager">' +
            '<button type="button" class="pager-btn" id="btnPrevCard" aria-label="上一张">&lt;</button>' +
            '<button type="button" class="pager-btn mono" id="btnNextCard" aria-label="下一张">' + (s.certIdx + 1) + '/' + list.length + ' &gt;</button>' +
          '</div>' +
        '</div>';
    } else {
      cardsHtml = '<div class="card cert-item-card" data-open-cert="' + UI.escapeHtml(list[0].certificate_id) + '">' + renderCertCardInner(list[0], false) + '</div>';
    }

    body.innerHTML = metricsHtml + filtersHtml + cardsHtml +
      '<div class="page-cta"><button class="btn btn-secondary btn-full" id="btnBottomAs">' + UI.icon("network") + ' AS 证书同步</button></div>';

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
    if (prevBtn) prevBtn.onclick = function () {
      s.certIdx = (s.certIdx - 1 + list.length) % list.length;
      ctx.renderApp();
    };
    var nextBtn = document.getElementById("btnNextCard");
    if (nextBtn) nextBtn.onclick = function () {
      s.certIdx = (s.certIdx + 1) % list.length;
      ctx.renderApp();
    };
    var stackEl = document.getElementById("certStack");
    if (stackEl) {
      UI.mountCardStack(stackEl, function (id) { ctx.openCertDetail(id); }, function () {
        s.certIdx = (s.certIdx + 1) % list.length;
        ctx.renderApp();
      });
    }
  }

  /* 渲染二级页 A：证书详情 / 重下包 / 更新续期 */
  function renderCertDetail(body, ctx) {
    var s = ctx.state;
    var c = (s.certs || []).find(function (x) { return x.certificate_id === s.selectedCertId; });
    if (!c) { s.subpage = null; ctx.renderApp(); return; }
    var isEnc = c.usage === "ENC";
    body.innerHTML =
      '<div class="card">' +
        '<div class="card-head"><span class="badge ' + (c.lifecycle_state === "ACTIVE" ? "badge-ok" : "badge-danger") + '">' + UI.escapeHtml(c.lifecycle_state) + '</span><span class="badge badge-neutral">用途: ' + UI.escapeHtml(c.usage || "SIGN") + '</span></div>' +
        '<div class="kv-list">' +
          '<div class="kv-row"><span class="kv-k">模板 / 角色</span><span class="kv-v">' + UI.escapeHtml(UI.formatTemplateLabel(c.template_code)) + ' · ' + UI.escapeHtml(c.protocol_role || "REQ") + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">授权网络</span><span class="kv-v">' + UI.escapeHtml(c.network_code || "-") + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">序列号</span><span class="kv-v mono">' + UI.escapeHtml((c.serial_hex || "-").slice(0, 20)) + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">短指纹</span><span class="kv-v mono">' + UI.escapeHtml(c.pubkey_fingerprint || "-") + '</span></div>' +
          '<div class="kv-row"><span class="kv-k">有效期</span><span class="kv-v">' + UI.escapeHtml((c.not_before || "").slice(0, 10)) + ' ~ ' + UI.escapeHtml((c.not_after || "").slice(0, 10)) + '</span></div>' +
        '</div>' +
      '</div>' +
      '<div class="section-label">导出证书包</div>' +
      '<div class="card">' +
        '<div class="radio-group is-row">' +
          '<button type="button" class="radio-option' + (s.detailBundleMode === "USER_AS" ? " is-checked" : "") + '" data-dbm="USER_AS"><span class="radio-dot"></span><span>USER + AS（精简）</span></button>' +
          '<button type="button" class="radio-option' + (s.detailBundleMode === "FULL" ? " is-checked" : "") + '" data-dbm="FULL"><span class="radio-dot"></span><span>完整包（含 CA）</span></button>' +
        '</div>' +
        '<div class="field"><label class="field-label" for="inpKeyPath">本地私钥路径（可选，用于下载后验真）</label><div class="input-group"><input class="input mono" id="inpKeyPath" placeholder="留空则尝试自动匹配本地索引" value="' + UI.escapeHtml(s.detailKeyPath) + '" readonly /><button class="btn btn-secondary btn-sm" id="btnPickKey">选择</button></div></div>' +
        '<div class="field-row" style="margin-top:8px">' +
          '<button class="btn btn-primary" id="btnExpP12"' + (s.busy ? " disabled" : "") + '>导出P12包</button>' +
          '<button class="btn btn-secondary" id="btnExpPem"' + (s.busy ? " disabled" : "") + '>导出PEM</button>' +
        '</div>' +
      '</div>' +
      '<div class="section-label">证书更新 / 续期（服务端策略决策）</div>' +
      '<div class="card">' +
        '<div class="switch-row">' +
          '<div class="switch-meta"><span class="switch-icon is-danger' + (s.renewWipeOld ? " is-on" : "") + '">' + UI.icon("alert") + '</span><div><div class="card-title">REKEY 后擦除旧签名私钥</div><div class="field-label">' + (isEnc ? "加密私钥不可删除，已强制禁用" : "仅在回执成功后覆写删除旧签名私钥") + '</div></div></div>' +
          '<button type="button" class="toggle-switch' + (s.renewWipeOld ? " is-on" : "") + (isEnc ? " is-disabled" : "") + '" id="swWipe" ' + (isEnc ? "disabled" : "") + '><span class="toggle-thumb"></span></button>' +
        '</div>' +
        '<div class="step-bar">' +
          '<div class="step-node' + (s.renewStep >= 1 ? " is-done" : "") + '">1. Challenge</div>' +
          '<div class="step-node' + (s.renewStep >= 2 ? " is-done" : "") + '">2. Submit</div>' +
          '<div class="step-node' + (s.renewStep >= 3 ? " is-done" : "") + '">3. Ack 回执</div>' +
        '</div>' +
        (s.renewResult ? '<div class="kv-row"><span class="kv-k">换证结果</span><span class="kv-v mono">' + UI.escapeHtml(s.renewResult) + '</span></div>' : "") +
        '<button class="btn btn-primary btn-full" id="btnRenew"' + (c.lifecycle_state !== "ACTIVE" || s.busy ? " disabled" : "") + '>' + UI.icon("refresh") + (s.busy ? " 正在执行更新/续期..." : " 发起更新 / 续期挑战") + '</button>' +
      '</div>';

    body.querySelectorAll("[data-dbm]").forEach(function (b) {
      b.onclick = function () { s.detailBundleMode = b.getAttribute("data-dbm"); ctx.renderApp(); };
    });
    document.getElementById("inpKeyPath").oninput = function (ev) { s.detailKeyPath = ev.target.value.trim(); };
    document.getElementById("btnPickKey").onclick = function () {
      UI.callHost("os.pick_file", { kind: "key" }).then(function (r) {
        if (r.ok && r.data.path) { s.detailKeyPath = r.data.path; ctx.renderApp(); }
      });
    };
    var isWapi1Cert = /wapi[-_]?1|ecdsa[-_]?(192|custom)/i.test(String(c.template_code || ""));
    var expP12Btn = document.getElementById("btnExpP12");
    if (expP12Btn) expP12Btn.onclick = function () {
      var includeCa = (!isWapi1Cert && s.detailBundleMode === "FULL");
      var tip = isWapi1Cert
        ? "打包内容：用户证书 + 用户私钥 + AS 证书（自签名）"
        : (includeCa
            ? "打包内容：用户证书 + 用户私钥 + AS 签名证 + AS 加密证 + AS 签名/加密 CA 链证书"
            : "打包内容：用户证书 + 用户私钥 + AS 签名证 + AS 加密证");
      ctx.showModal(
        "导出P12包",
        '<div class="field-label" style="margin-bottom:8px">' + tip + '</div>' +
        '<div class="field"><label class="field-label" for="mP12Prof">加密方式</label>' +
          '<select class="select" id="mP12Prof">' +
            '<option value="GM" selected>国密（SM4-CBC + HMAC-SM3）</option>' +
            '<option value="COMPAT">现代兼容（AES-256-CBC + HMAC-SHA256）</option>' +
            '<option value="LEGACY">传统兼容（3DES-CBC + HMAC-SHA1）</option>' +
            '<option value="LEGACY_RC2">旧系统兼容（3DES + RC2-40-CBC + HMAC-SHA1）</option>' +
          '</select>' +
        '</div>' +
        '<div class="field"><label class="field-label" for="mP12Pass">P12 打包口令</label><input class="input" id="mP12Pass" type="password" placeholder="请输入打包口令" /></div>' +
        '<div class="field"><label class="field-label">导出目录</label><div class="input-group"><input class="input mono" id="mExpDir" readonly value="' + UI.escapeHtml(s.exportDirDesc || "Download/CIS_Certs/") + '" /><button type="button" class="btn btn-secondary btn-sm" id="mPickDir">选择</button></div></div>',
        '<button class="btn btn-secondary" id="mExpCancel">取消</button><button class="btn btn-primary" id="mExpGo">确认导出</button>'
      );
      document.getElementById("mExpCancel").onclick = ctx.closeModal;
      document.getElementById("mPickDir").onclick = function () {
        UI.callHost("os.pick_export_dir").then(function (r) {
          if (r.ok && r.data && r.data.tree_uri) {
            s.exportTreeUri = r.data.tree_uri;
            s.exportDirDesc = r.data.desc || "已选目录";
            var dEl = document.getElementById("mExpDir");
            if (dEl) dEl.value = s.exportDirDesc;
          }
        });
      };
      document.getElementById("mExpGo").onclick = function () {
        var pass = (document.getElementById("mP12Pass").value || "");
        var prof = document.getElementById("mP12Prof").value || "GM";
        if (!pass) { ctx.toast("请输入 P12 打包口令"); return; }
        ctx.closeModal();
        s.busy = true; ctx.renderApp();
        UI.callHost("certs.export_p12", {
          application_id: c.application_id,
          certificate_id: c.certificate_id || "",
          template_code: c.template_code || "",
          key_path: s.detailKeyPath,
          include_ca: includeCa,
          p12_profile: prof,
          p12_passphrase: pass,
          export_tree_uri: s.exportTreeUri || ""
        }).then(function (res) {
          s.busy = false;
          if (res.ok && res.data) {
            var fn = (res.data.files && res.data.files[0]) ? res.data.files[0] : "";
            ctx.toast("已导出：" + (res.data.location || "") + fn);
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
      var modeHtml = isWapi1Cert
        ? '<div class="field-label" style="margin-bottom:8px">WAPI1.0将导出user_cert.cer 与as_cert.cer证书。</div>'
        : '<div class="field-label" style="margin-bottom:8px">' +
            (includeCa
              ? "导出：用户证书 + 用户私钥 + AS 签名证 + AS 加密证+ AS 签名/加密 CA 链证书"
              : "导出：用户证书+用户私钥+AS 签名证 + AS 加密证") +
          '</div>';
      ctx.showModal(
        "导出PEM",
        modeHtml +
        '<div class="field"><label class="field-label">导出目录</label><div class="input-group"><input class="input mono" id="mExpDir" readonly value="' + UI.escapeHtml(s.exportDirDesc || "Download/CIS_Certs/") + '" /><button type="button" class="btn btn-secondary btn-sm" id="mPickDir">选择</button></div></div>',
        '<button class="btn btn-secondary" id="mExpCancel">取消</button><button class="btn btn-primary" id="mExpGo">确认导出</button>'
      );
      document.getElementById("mExpCancel").onclick = ctx.closeModal;
      document.getElementById("mPickDir").onclick = function () {
        UI.callHost("os.pick_export_dir").then(function (r) {
          if (r.ok && r.data && r.data.tree_uri) {
            s.exportTreeUri = r.data.tree_uri;
            s.exportDirDesc = r.data.desc || "已选目录";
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
          key_path: s.detailKeyPath,
          include_ca: (!isWapi1Cert && s.detailBundleMode === "FULL"),
          export_tree_uri: s.exportTreeUri || ""
        }).then(function (res) {
          s.busy = false;
          if (res.ok && res.data) {
            var cnt = res.data.files ? res.data.files.length : 0;
            ctx.toast("已导出 " + cnt + " 个 PEM 文件至 " + (res.data.location || ""));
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
        certificate_id: c.certificate_id, old_key_path: s.detailKeyPath, wipe_old_sign_key: !isEnc && s.renewWipeOld
      }).then(function (res) {
        s.busy = false;
        if (!res.ok) { s.renewStep = 0; ctx.toast(UI.formatError(res)); ctx.renderApp(); return; }
        s.renewStep = 3;
        s.renewResult = "action=" + res.data.action + " | new=" + (res.data.new_certificate_id || "").slice(0, 14) + "...";
        ctx.toast("换证/续期成功并已完成回执");
        ctx.renderApp();
      });
    };
  }

  /* 渲染二级页 B：AS 证书同步 */
  function renderAsPage(body, ctx) {
    var s = ctx.state;
    var a = s.asResult;
    var items = (a && a.data && a.data.certificates) ? a.data.certificates : [];
    var nets = s.profile.networks || [];
    var asModes = [
      { code: "DUAL", label: "主+备" },
      { code: "PRIMARY", label: "主证书" },
      { code: "CANDIDATE", label: "候补证" }
    ];
    var asProtos = [
      { code: "AS_SM_SM", label: "WAPI 2.0" },
      { code: "WAPI_1_0_ECDSA", label: "WAPI 1.0" }
    ];
    var isWapi1 = (s.asProto === "WAPI_1_0_ECDSA");
    var slotLabelMap = { PRIMARY: "主证书", CANDIDATE: "候补证" };
    var roleLabelMap = { AS: "AS 自签名证", AS_SIGN: "AS 签名证", AS_ENC: "AS 加密证", CA_INT: "中级 CA", CA_ROOT: "根 CA" };
    var netFieldHtml = nets.length
      ? '<select class="select" id="inpAsNet">' +
          nets.map(function (n) {
            var lbl = n.network_name ? (n.network_name + " (" + n.network_code + ")") : n.network_code;
            return '<option value="' + UI.escapeHtml(n.network_code) + '"' + (s.asNet === n.network_code ? " selected" : "") + ">" + UI.escapeHtml(lbl) + "</option>";
          }).join("") +
        "</select>"
      : '<input class="input mono" id="inpAsNet" placeholder="如 AS001（单网络可留空）" value="' + UI.escapeHtml(s.asNet) + '" />';
    var rotText = (a && a.data && a.data.rotation_state === "DUAL_TRANSITION") ? "双证过渡期" : "稳态";

    body.innerHTML =
      '<div class="card card-form">' +
        '<div class="field"><label class="field-label" for="inpAsNet">所属网络</label>' + netFieldHtml + '</div>' +
        '<div class="field"><span class="field-label">协议类型</span><div class="radio-group is-row">' +
          asProtos.map(function (p) {
            return '<button type="button" class="radio-option' + (s.asProto === p.code ? " is-checked" : "") + '" data-asp="' + p.code + '"><span class="radio-dot"></span><span>' + p.label + "</span></button>";
          }).join("") +
        '</div></div>' +
        (isWapi1 ? "" :
          '<div class="field"><span class="field-label">拉取模式</span><div class="radio-group is-row">' +
            asModes.map(function (m) {
              return '<button type="button" class="radio-option' + (s.asMode === m.code ? " is-checked" : "") + '" data-asm="' + m.code + '"><span class="radio-dot"></span><span>' + m.label + "</span></button>";
            }).join("") +
          '</div></div>' +
          '<div class="switch-row">' +
            '<div class="switch-meta"><span class="switch-icon' + (s.asWithCa ? " is-on" : "") + '">' + UI.icon("network") + '</span><div><div class="card-title">同时附带递归 CA 链</div><div class="field-label">首次入网设备可开启</div></div></div>' +
            '<button type="button" class="toggle-switch' + (s.asWithCa ? " is-on" : "") + '" id="swAsCa"><span class="toggle-thumb"></span></button>' +
          '</div>') +
        '<button class="btn btn-primary btn-full" id="btnFetchAs"' + (s.busy ? " disabled" : "") + '>' + UI.icon("download") + (s.busy ? " 正在同步 AS 证书..." : " 同步 AS 证书") + '</button>' +
      '</div>' +
      (a ? '<div class="section-label">同步结果</div><div class="card">' +
        '<div class="card-head"><span class="badge ' + ((a.data && a.data.rotation_state === "DUAL_TRANSITION") ? "badge-warn" : "badge-ok") + '">' + rotText + '</span><button class="btn-ghost" id="btnOpenAsDir">打开目录</button></div>' +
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
        ctx.toast("AS 证书已同步并落盘");
        ctx.renderApp();
      });
    };
    var openDir = document.getElementById("btnOpenAsDir");
    if (openDir) openDir.onclick = function () { UI.callHost("os.open_dir", { path: s.asOutDir }); };
  }

  /* 渲染 Tab 4：设置（合并 CIS IP+端口、账号密码登录与跳过自签 TLS 开关） */
  function renderSettingsTab(body, ctx) {
    var s = ctx.state;
    var MASK_PASS = "***";
    var passDisplay = s.loginPassDraft ? s.loginPassDraft : (s.hasSavedPassword ? MASK_PASS : "");
    var authBadge = s.loggedIn
      ? '<span class="badge badge-ok">已登录</span>'
      : '<span class="badge badge-neutral">未登录</span>';
    body.innerHTML =
      '<div class="section-head">' +
        '<div class="section-label">服务器与账号登录</div>' +
        authBadge +
      '</div>' +
      '<div class="card card-form">' +
        '<div class="field-row field-row-wide">' +
          '<div class="field"><label class="field-label" for="inpHost">CIS 服务器 IP</label><input class="input mono" id="inpHost" placeholder="192.168.100.119" value="' + UI.escapeHtml(s.serverHost) + '" /></div>' +
          '<div class="field"><label class="field-label" for="inpPort">端口</label><input class="input mono" id="inpPort" type="number" inputmode="numeric" value="' + UI.escapeHtml(s.serverPort) + '" /></div>' +
        '</div>' +
        '<div class="field-row field-row-wide">' +
          '<div class="field"><label class="field-label" for="inpUser">账号</label><input class="input" id="inpUser" placeholder="目录账号" value="' + UI.escapeHtml(s.loginName) + '" /></div>' +
          '<div class="field"><label class="field-label" for="inpPass">密码</label><input class="input" type="password" id="inpPass" placeholder="目录密码" value="' + UI.escapeHtml(passDisplay) + '" /></div>' +
        '</div>' +
        '<div class="input-group">' +
          '<button class="btn ' + (s.loggedIn ? "btn-secondary" : "btn-primary") + '" style="flex:1" id="btnDoLogin"' + (s.busy ? " disabled" : "") + '>' + (s.busy ? (s.loggedIn ? "正在处理..." : "正在登录...") : (s.loggedIn ? "退出登录" : "登 录")) + '</button>' +
          '<button type="button" class="btn btn-secondary btn-action-side btn-check' + (s.autoLogin ? " is-checked" : "") + '" id="chkSave" role="checkbox" aria-checked="' + (s.autoLogin ? "true" : "false") + '"><span class="check-box">' + (s.autoLogin ? "&#10003;" : "") + '</span><span>保存</span></button>' +
        '</div>' +
        '<div class="switch-row">' +
          '<div class="switch-meta"><span class="switch-icon is-danger' + (s.insecureTest ? " is-on" : "") + '">' + UI.icon("alert") + '</span><div><div class="card-title">跳过自签 TLS 校验</div><div class="field-label">仅限内网联调测试开启</div></div></div>' +
          '<button type="button" class="toggle-switch' + (s.insecureTest ? " is-on" : "") + '" id="swInsec"><span class="toggle-thumb"></span></button>' +
        '</div>' +
      '</div>' +
      '<div class="section-label">HTTPS 私有可信根 CA</div>' +
      '<div class="card">' +
        '<div class="card-head"><span class="kv-k">信任状态</span>' + (s.caTrusted ? '<span class="badge badge-ok">已信任</span>' : '<span class="badge badge-warn">未安装</span>') + '</div>' +
        '<div class="input-group">' +
          '<button class="btn btn-primary" style="flex:1" id="btnDlCa"' + (s.busy ? " disabled" : "") + '>' + UI.icon("shieldCheck") + ' 下载并安装根 CA</button>' +
          '<button class="btn btn-secondary btn-action-side" id="btnImpCa">本地导入</button>' +
        '</div>' +
      '</div>' +
      '<div class="section-label">本地存储</div>' +
      '<div class="card">' +
        '<div class="field"><label class="field-label" for="inpOut">证书输出目录</label><div class="input-group"><input class="input mono" id="inpOut" value="' + UI.escapeHtml(s.outDir) + '" readonly /><button class="btn btn-secondary btn-sm" id="btnPickOut">' + UI.icon("folder") + '</button></div></div>' +
      '</div>' +
      '<div class="page-cta">' +
        '<button class="btn btn-secondary btn-full" id="btnLogs">' + UI.icon("log") + ' 查看操作日志</button>' +
      '</div>';

    var userEl = document.getElementById("inpUser");
    var passEl = document.getElementById("inpPass");
    userEl.oninput = function (ev) { s.loginName = ev.target.value; };
    passEl.onfocus = function () {
      if (passEl.value === MASK_PASS && !s.loginPassDraft) passEl.select();
    };
    passEl.oninput = function (ev) { s.loginPassDraft = ev.target.value; };

    /* 同步当前表单输入到内存状态，避免重渲染时丢失未保存密码 */
    function syncFormDrafts() {
      s.serverHost = document.getElementById("inpHost").value.trim();
      var p = parseInt(document.getElementById("inpPort").value, 10);
      s.serverPort = isNaN(p) ? 9111 : p;
      s.loginName = userEl.value.trim();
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
        out_dir: s.outDir,
        insecure: s.insecureTest
      }).then(function (r) {
        if (r.ok && r.data) {
          s.serverUrl = r.data.server_url || "";
          s.hasSavedPassword = Boolean(r.data.has_saved_password);
        }
        return r;
      });
    }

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
          s.loggedIn = false;
          s.certs = [];
          ctx.toast("已退出登录");
          ctx.renderApp();
        });
        return;
      }
      var u = userEl.value.trim();
      var rawPass = passEl.value;
      var useSaved = (rawPass === MASK_PASS && !s.loginPassDraft && s.hasSavedPassword);
      var submitPass = useSaved ? "" : rawPass;
      syncFormDrafts();
      if (!s.serverHost) { ctx.toast("请先填写 CIS 服务器 IP"); document.getElementById("inpHost").focus(); return; }
      if (!u) { ctx.toast("请填写目录账号"); return; }
      if (!submitPass && !useSaved) { ctx.toast("请填写密码"); return; }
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
              errRaw.indexOf("invalid_credentials") >= 0;
            ctx.toast(isCredErr ? "账号或密码错误" : UI.formatError(res));
            ctx.renderApp();
            return;
          }
          s.loggedIn = true;
          s.loginName = res.data.login_name || u;
          s.autoLogin = Boolean(res.data.auto_login);
          s.hasSavedPassword = Boolean(res.data.has_saved_password);
          s.loginPassDraft = "";
          ctx.applyProfile(res.data.profile);
          ctx.toast("已登录");
          ctx.renderApp();
        });
      });
    };
    document.getElementById("btnPickOut").onclick = function () {
      UI.callHost("os.pick_dir").then(function (r) {
        if (r.ok && r.data.path) { s.outDir = r.data.path; ctx.toast("输出目录已更新"); ctx.renderApp(); }
      });
    };
    document.getElementById("btnDlCa").onclick = function () {
      s.serverHost = document.getElementById("inpHost").value.trim();
      if (!s.serverHost) { ctx.toast("请先填写 CIS 服务器 IP 与端口"); return; }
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
    document.getElementById("btnLogs").onclick = function () { ctx.openLogsModal(); };
  }

  global.CisAppViews = global.CisAppViews || {};
  global.CisAppViews.renderCertsTab = renderCertsTab;
  global.CisAppViews.renderCertDetail = renderCertDetail;
  global.CisAppViews.renderAsPage = renderAsPage;
  global.CisAppViews.renderSettingsTab = renderSettingsTab;
})(window);
