/*
 * 中文模块说明：服务端错误码、HTTP 状态码与本地 C SDK 错误码的自然语言映射（中英文双语）。
 */
(function (global) {
  "use strict";

  var MSG = {
    /* 续期 / 换证相关 */
    "autoenroll.renewal.too_young": ["证书签发时间太短，暂不支持更新，请稍后再试", "Certificate is too new to renew yet"],
    "autoenroll.renewal.not_in_window": ["证书尚未进入可续期时间窗口，请临近到期再操作", "Certificate is not in the renewal window yet"],
    "autoenroll.renewal.expired": ["证书已过期，无法直接续期，请重新申领", "Certificate has expired; please enroll again"],
    "autoenroll.renewal.revoked": ["证书已吊销，无法更新或续期", "Certificate is revoked and cannot be renewed"],
    "autoenroll.renewal.already_replaced": ["该证书已被新证书替代，请使用最新证书", "Certificate has already been replaced"],
    "autoenroll.renewal.already_in_progress": ["该证书已有进行中的更新任务，请勿重复提交", "A renewal is already in progress"],
    "autoenroll.renewal.chain_too_deep": ["证书更新次数已达上限，请重新申领新证书", "Renewal chain limit reached; please enroll again"],
    "autoenroll.renewal.issuer_expired": ["签发 CA 已过期，请联系管理员", "Issuing CA has expired; contact your admin"],
    "autoenroll.renewal.issuer_inactive": ["签发 CA 未启用或已停用，请联系管理员", "Issuing CA is inactive; contact your admin"],
    "autoenroll.renewal.principal_disabled": ["当前账号已停用，无法续期", "Account is disabled and cannot renew"],
    "autoenroll.renewal.temp_forbidden": ["临时/访客证书不支持续期，请重新申领", "Temporary certs cannot be renewed; enroll again"],
    "autoenroll.renewal.not_hosted_key": ["当前证书不支持服务端托管续期", "Managed renewal is not supported for this cert"],
    "autoenroll.renewal.owner_missing": ["证书归属信息缺失，请联系管理员", "Certificate owner info is missing"],
    "autoenroll.renewal.forbidden": ["无权操作该证书的更新或续期", "Not allowed to renew this certificate"],
    "autoenroll.renewal.signature_invalid": ["私钥签名校验未通过，请确认所选私钥与证书匹配", "Signature check failed; verify the local key matches"],
    "autoenroll.renewal.ack_signature_invalid": ["新私钥回执签名校验未通过", "Ack signature verification failed"],
    "autoenroll.renewal.ack_forbidden": ["无权提交该更新回执", "Not allowed to acknowledge this renewal"],
    "autoenroll.renewal.ack_state_invalid": ["更新任务状态异常，请刷新后重试", "Invalid renewal state; refresh and retry"],
    "autoenroll.renewal.nonce_mismatch": ["验证随机码已失效，请重新发起更新", "Challenge nonce mismatch; please retry"],
    "autoenroll.renewal.csr_invalid": ["生成的续期请求无效，请重试", "Invalid renewal request (CSR)"],
    "autoenroll.renewal.p10_required": ["本次换钥续期需要上传新的 P10 请求", "A new P10 request is required for rekey"],
    "autoenroll.renewal.same_pubkey_forbidden": ["换钥续期不能复用旧公钥，请重新生成密钥", "Rekey must use a new key pair"],
    "autoenroll.renewal.invalid_args": ["更新请求参数不完整，请重试", "Invalid renewal parameters"],

    /* 证书包与查询 */
    "autoenroll.bundle.forbidden": ["无权下载该证书包", "Not allowed to download this bundle"],
    "autoenroll.bundle.not_found": ["未找到对应的证书包记录", "Certificate bundle not found"],
    "autoenroll.bundle.no_active_cert": ["该申请暂无已签发的有效证书", "No active certificate for this application"],
    "autoenroll.bundle.invalid": ["证书包下载参数无效", "Invalid bundle download parameters"],
    "autoenroll.bundle.too_large": ["证书包体积超出限制", "Certificate bundle is too large"],
    "autoenroll.query.too_large": ["查询结果过大，请缩小筛选范围", "Query result is too large; narrow filters"],

    /* 扫码 P10 上传 */
    "autoenroll.p10.account_mismatch": ["扫码账号与发起申请的账号不一致", "Signed-in account does not match the QR session"],
    "autoenroll.p10.algorithm_mismatch": ["密钥算法与所选模板不匹配，请重新操作", "Key algorithm does not match the template"],
    "autoenroll.p10.fingerprint_mismatch": ["公钥指纹核对不一致，请重新上传并核对", "Public key fingerprint mismatch"],
    "autoenroll.p10.fingerprint_unconfirmed": ["请先在电脑端确认公钥短指纹", "Confirm the short fingerprint on PC first"],
    "autoenroll.p10.not_uploaded": ["尚未收到 P10 文件，请先上传", "P10 has not been uploaded yet"],
    "autoenroll.p10.size_invalid": ["P10 文件大小超出限制", "Invalid P10 size"],
    "autoenroll.p10.too_large": ["P10 文件过大", "P10 file is too large"],
    "autoenroll.p10.invalid": ["P10 请求格式无效", "Invalid P10 format"],
    "autoenroll.p10.context_corrupt": ["扫码会话已损坏，请在电脑端重新生成二维码", "Scan session corrupted; generate a new QR on PC"],

    /* 访客 / 测试凭证 */
    "autoenroll.voucher.already_used_or_expired": ["凭证已被使用或已过期", "Voucher already used or expired"],
    "autoenroll.voucher.not_found": ["未找到该凭证，请核对链接或令牌", "Voucher not found; check the link or token"],
    "autoenroll.voucher.verify_failed": ["核验码或手机号后 4 位不正确", "Verification code or phone digits do not match"],
    "autoenroll.voucher.locked_by_failures": ["连续输错次数过多，该凭证已锁定", "Too many failed attempts; voucher is locked"],
    "autoenroll.voucher.daily_quota_exceeded": ["今日申领配额已用完，请明日再试", "Daily voucher quota exceeded"],
    "autoenroll.voucher.p12_disabled": ["当前凭证不支持托管 P12 交付", "Managed P12 delivery is disabled for this voucher"],
    "autoenroll.voucher.p12_password_invalid": ["P12 口令不符合要求（至少 8 位）", "Invalid P12 password (min 8 chars)"],
    "autoenroll.voucher.phone_required": ["请输入手机号后 4 位", "Last 4 phone digits are required"],
    "autoenroll.voucher.mac_required": ["该凭证缺少设备 MAC 信息", "Device MAC is required for this voucher"],
    "autoenroll.voucher.sponsor_inactive": ["担保人账号已停用，凭证暂不可用", "Sponsor account is inactive"],
    "autoenroll.voucher.ticket_not_downloadable": ["当前状态暂不可下载证书，请等待审批或稍后再试", "Certificate is not ready for download yet"],

    /* 令牌与票据 */
    "autoenroll.token.expired": ["登录或二维码令牌已过期，请重新获取", "Token expired; please try again"],
    "autoenroll.token.revoked": ["令牌已失效，请重新登录或扫码", "Token revoked; sign in or scan again"],
    "autoenroll.token.invalid": ["令牌无效，请重新登录或核对二维码", "Invalid token"],
    "autoenroll.token.malformed": ["令牌格式不正确", "Malformed token"],
    "autoenroll.token.signature_invalid": ["令牌校验失败，请重新登录", "Token signature invalid"],
    "autoenroll.ticket.invalid": ["下载票据无效或已过期", "Download ticket invalid or expired"],

    /* 申领 / 模板 / 策略 */
    "capp.idempotency_key_reused": ["申请流水号与历史申请冲突，已自动刷新，请重新提交", "Request ID conflicted; refreshed, please submit again"],
    "capp.network_required": ["当前账号已授权多个网络，请先选择授权网络", "Multiple networks available; please select one"],
    "capp.network_unauthorized": ["目标网络未授权或已停用，请联系管理员", "Network unauthorized or disabled"],
    "capp.template_unusable": ["所选模板暂不可用，请联系管理员检查配置", "Selected template is currently unavailable"],
    "capp.template_version_changed": ["模板配置已更新，请重新登录后再试", "Template updated; please sign in again"],
    "capp.issuance_route_not_configured": ["未配置对应的签发通道，请联系管理员", "No issuance route configured for this template"],
    "capp.issuer_not_active": ["签发 CA 未启用或已停用，请联系管理员", "Issuing CA is inactive"],
    "capp.issuer_certificate_expired": ["签发 CA 证书已过期，请联系管理员", "Issuing CA certificate has expired"],
    "capp.issuer_algorithm_mismatch": ["签发 CA 算法与模板不匹配，请联系管理员", "Issuer algorithm does not match the template"],
    "capp.csr_invalid": ["证书请求格式无效，请重试", "Invalid certificate request"],
    "capp.csr_policy_rejected": ["证书请求未通过策略校验", "Certificate request rejected by policy"],
    "capp.duplicate_csr_pubkey": ["该公钥已被其他申请使用，请重新生成密钥", "This public key was already used"],
    "capp.wapi1_crypto_not_ready": ["服务端 WAPI 1.0 密码组件尚未就绪，请联系管理员", "Server WAPI 1.0 crypto is not ready"],
    "capp.ecdsa_custom_not_ready": ["服务端定制曲线组件尚未就绪，请联系管理员", "Server custom ECDSA crypto is not ready"],
    "capp.employee_requires_directory_login": ["请先使用企业目录账号登录", "Directory account sign-in required"],
    "capp.request_too_large": ["请求内容过大", "Request payload is too large"],
    "capp.not_found": ["未找到对应的申请记录", "Application not found"],
    "capp.certificate_not_active": ["证书当前不是有效状态", "Certificate is not active"],
    "capp.issue_failed": ["证书签发失败，请稍后重试或联系管理员", "Issuance failed; retry or contact admin"],
    "capp.prepare_failed": ["准备签发材料失败，请稍后重试", "Failed to prepare issuance"],
    "capp.commit_outcome_unknown": ["提交结果未确认，请先到「我的证书」刷新核实再重试", "Result uncertain; check My Certs before retrying"],
    "template.not_found": ["所选证书模板不存在或已停用", "Template not found or disabled"],
    "template.validate.combination_mismatch": ["所选申请类型、角色与模板不匹配", "Selected type, role, and template do not match"],
    "template.validate.invalid": ["模板参数校验失败", "Invalid template parameters"],
    "policy.auto_approve_days_exceeded": ["申请天数超过自动审批上限，需人工审核", "Validity exceeds auto-approval limit; manual review needed"],
    "policy.device_owner_mismatch": ["所选设备不属于当前账号", "Selected device does not belong to this account"],
    "crypto.wapi.profile_not_loaded": ["服务端 WAPI 1.0 曲线配置未加载，请联系管理员", "Server WAPI 1.0 curve profile not loaded"],

    /* 顶层大写错误码 */
    "AUTO_ENROLL_DISABLED": ["服务端未启用自动申领服务，请联系管理员开启", "Auto-enroll is disabled on the server"],
    "RATE_LIMITED": ["请求过于频繁，请稍后再试", "Too many requests; please wait"],
    "AUTHENTICATION_REQUIRED": ["登录会话已过期，请重新登录", "Session expired; please sign in again"],
    "AUTHENTICATION_FAILED": ["账号或密码错误", "Invalid account or password"],
    "INVALID_TICKET": ["下载票据无效或已过期", "Invalid or expired download ticket"],
    "IDEMPOTENCY_KEY_REQUIRED": ["缺少防重复流水号，请刷新后重试", "Missing request ID; refresh and retry"],
    "RESOURCE_NOT_FOUND": ["未找到对应资源", "Resource not found"],
    "PAYLOAD_TOO_LARGE": ["提交内容过大", "Payload too large"],
    "SERVICE_UNAVAILABLE": ["服务暂不可用，请稍后重试", "Service temporarily unavailable"],
    "TOKEN_KEY_UNAVAILABLE": ["服务端令牌密钥暂不可用，请联系管理员", "Server token key unavailable"],
    "APPLY_FAILED": ["申领提交失败，请检查参数或稍后重试", "Enrollment failed; check inputs or retry"],
    "RENEWAL_FAILED": ["证书更新失败，请稍后重试", "Renewal failed; please try again"],
    "BUNDLE_FAILED": ["证书包下载失败，请稍后重试", "Bundle download failed; please retry"],
    "QUERY_FAILED": ["查询失败，请稍后重试", "Query failed; please try again"],
    "INTERNAL_ERROR": ["服务端内部错误，请稍后重试", "Server error; please try again"],
    "INVALID_ARGUMENT": ["请求参数有误，请检查输入", "Invalid input parameters"],
    "METHOD_NOT_ALLOWED": ["不支持的请求方式", "Request method not allowed"]
  };

  /* 提取服务端 JSON 响应里的错误码（如 HTTP 409: {"error":{"code":"..."}}） */
  function extractCode(raw) {
    if (!raw) return "";
    var s = String(raw);
    var m = s.match(/"code"\s*[:=]\s*"([^"]+)"/);
    if (m && m[1]) return m[1];
    var m2 = s.match(/\b((?:autoenroll|capp|policy|template|crypto)\.[a-z0-9_.]+)\b/i);
    if (m2 && m2[1]) return m2[1];
    var m3 = s.match(/\b(AUTO_ENROLL_DISABLED|RATE_LIMITED|AUTHENTICATION_REQUIRED|AUTHENTICATION_FAILED|INVALID_TICKET|IDEMPOTENCY_KEY_REQUIRED|RESOURCE_NOT_FOUND|PAYLOAD_TOO_LARGE|SERVICE_UNAVAILABLE|TOKEN_KEY_UNAVAILABLE|APPLY_FAILED|RENEWAL_FAILED|BUNDLE_FAILED|QUERY_FAILED|INTERNAL_ERROR|INVALID_ARGUMENT|METHOD_NOT_ALLOWED)\b/);
    if (m3 && m3[1]) return m3[1];
    return "";
  }

  /* 提取 HTTP 状态码 */
  function extractHttpStatus(res, raw) {
    if (res && res.http_status > 0) return res.http_status;
    var m = String(raw || "").match(/HTTP\s+(\d{3})/i);
    return m ? parseInt(m[1], 10) : 0;
  }

  /* 按当前语言取映射文本 */
  function pick(pair, isEn) {
    return isEn ? pair[1] : pair[0];
  }

  /* 将服务端错误码、HTTP 状态与本地 C SDK 错误转为自然语言提示 */
  function formatError(res) {
    var isEn = global.CisI18n && global.CisI18n.getLang() === "en";
    if (!res) return isEn ? "Unknown error" : "未知错误";
    var raw = String(res.error_message || "").trim();
    var codeStr = extractCode(raw);
    if (codeStr && MSG[codeStr]) return pick(MSG[codeStr], isEn);
    if (codeStr.indexOf("crypto.wapi.") === 0) {
      return isEn ? "Key algorithm does not match WAPI 1.0 template" : "密钥算法与 WAPI 1.0 模板不匹配，请重试";
    }
    if (codeStr.indexOf("autoenroll.config.") === 0) {
      return isEn ? "Server auto-enroll config is invalid; contact admin" : "服务端自动申领配置异常，请联系管理员";
    }

    var http = extractHttpStatus(res, raw);
    if (raw.indexOf("GLE=12175") >= 0 || raw.indexOf("GLE=12045") >= 0 || raw.indexOf("GLE=12038") >= 0 ||
        raw.indexOf("SSLHandshakeException") >= 0 || raw.indexOf("CertPathValidatorException") >= 0 ||
        raw.indexOf("Trust anchor") >= 0 || raw.indexOf("SSLPeerUnverifiedException") >= 0 ||
        raw.indexOf("NSURLErrorServerCertificate") >= 0 || raw.indexOf("-1202") >= 0) {
      return isEn ? "TLS verification failed. Install the root CA in Settings." : "HTTPS 证书校验未通过，请在「设置」安装私有根 CA 或开启测试开关";
    }
    if (raw.indexOf("GLE=12029") >= 0 || raw.indexOf("GLE=12007") >= 0 || raw.indexOf("GLE=12002") >= 0 ||
        raw.indexOf("ConnectException") >= 0 || raw.indexOf("UnknownHostException") >= 0 ||
        raw.indexOf("SocketTimeoutException") >= 0 || raw.indexOf("NSURLErrorCannotConnect") >= 0 ||
        raw.indexOf("NSURLErrorTimedOut") >= 0) {
      return isEn ? "Cannot reach CIS server. Check IP, port, and network." : "无法连接到服务器，请检查 CIS 地址、端口与网络连通性";
    }

    if (http === 401) return isEn ? "Session expired. Please sign in again." : "登录会话已过期，请重新登录";
    if (http === 403) return isEn ? "Access denied for this action." : "无权执行该操作";
    if (http === 404) return isEn ? "Requested item was not found." : "未找到对应的资源或记录";
    if (http === 409) return isEn ? "Action conflicts with current state. Refresh and retry." : "当前状态不允许此操作，请刷新后重试";
    if (http === 413) return isEn ? "Submitted data is too large." : "提交内容过大";
    if (http === 429) return isEn ? "Too many requests. Please try again later." : "请求过于频繁，请稍后再试";
    if (http >= 500) return isEn ? "Server error. Please try again later." : "服务端处理异常，请稍后重试";

    /* 未包含原始 JSON / HTTP 前缀且非空时，保留已有自然语言提示 */
    if (raw && raw.indexOf("{") < 0 && !/^HTTP\s+\d{3}/i.test(raw)) {
      if (isEn && /[\u4e00-\u9fa5]/.test(raw)) {
        if (raw.indexOf("私钥") >= 0 && raw.indexOf("未找到") >= 0) return "Matching local private key not found";
        if (raw.indexOf("已取消") >= 0) return "Cancelled";
      } else {
        return raw;
      }
    }

    /* 本地 C SDK 错误码兜底（cis_cli_err_t） */
    if (res.code === -1) return isEn ? "Invalid request parameters" : "输入参数无效，请检查后重试";
    if (res.code === -2) return isEn ? "Blocked: server address does not match Settings" : "目标地址与当前配置的服务器不一致，已拦截";
    if (res.code === -3) return isEn ? "Network request failed. Check server and network." : "网络请求失败，请检查服务器与网络连接";
    if (res.code === -4) return isEn ? "Cryptographic operation failed" : "本地密码运算失败，请重试";
    if (res.code === -5) return isEn ? "Failed to read or write local file" : "本地文件读写失败，请检查输出目录权限";
    if (res.code === -6) return isEn ? "Data size exceeds limit" : "数据大小超出限制";
    if (res.code === -7) return isEn ? "Invalid server response" : "服务端响应解析失败，请稍后重试";
    if (res.code === -8) return isEn ? "Certificate does not match local private key" : "证书公钥与本地私钥不匹配";

    return isEn ? ("Operation failed (code=" + res.code + ")") : ("操作失败 (code=" + res.code + ")");
  }

  global.CisErrorMap = {
    formatError: formatError,
    extractCode: extractCode
  };
})(window);

