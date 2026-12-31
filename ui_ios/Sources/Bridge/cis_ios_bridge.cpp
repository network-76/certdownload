/*
 * 中文模块说明：iOS C++ 桥接实现，将纯 C SDK 与 P12 导出能力封装为统一 JSON 信封返回给 Swift。
 * 遵循安全红线：短期 Bearer 令牌、目录口令与 P12 口令在栈上用完即通过 cis_cli_memzero 擦零。
 */
#include "cis_cert_client.h"
#include "cis_ios_bridge.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

extern "C" {
cis_cli_err_t cis_android_export_p12_file(
    const char *profile,
    const char *priv_key_path,
    const char *user_cert_path,
    const char *const *extra_cert_paths,
    size_t extra_cert_count,
    const char *passphrase,
    const char *friendly_name,
    const char *out_p12_path,
    char *err_buf,
    size_t err_cap);
}

namespace {

static std::string safe_str(const char *s) {
    return s != nullptr ? std::string(s) : std::string();
}

static std::string jquote(const std::string &s) {
    std::string out = "\"";
    out.reserve(s.size() + 8U);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20U) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", (unsigned int)c);
            out += buf;
        } else {
            out.push_back((char)c);
        }
    }
    out.push_back('"');
    return out;
}

static char *dup_cstr(const std::string &s) {
    char *p = (char *)std::malloc(s.size() + 1U);
    if (p == nullptr) return nullptr;
    std::memcpy(p, s.c_str(), s.size() + 1U);
    return p;
}

static char *make_reply(cis_cli_err_t rc, long http_status,
                        const std::string &data_json, const char *err_msg) {
    std::string json = "{\"ok\":" + std::string(rc == CIS_CLI_OK ? "true" : "false") +
                       ",\"code\":" + std::to_string((int)rc) +
                       ",\"http_status\":" + std::to_string(http_status) +
                       ",\"data\":" + (data_json.empty() ? "{}" : data_json) +
                       ",\"error\":" + jquote(err_msg ? err_msg : "") + "}";
    return dup_cstr(json);
}

struct CfgGuard {
    cis_cli_config_t cfg;
    std::string host_buf;
    const char *allow_ptr;

    CfgGuard(const char *base_url, const char *allow_host, int insecure, const char *token)
        : host_buf(safe_str(allow_host)), allow_ptr(nullptr) {
        allow_ptr = host_buf.empty() ? nullptr : host_buf.c_str();
        cis_cli_config_init(&cfg, base_url ? base_url : "",
                            allow_ptr ? &allow_ptr : nullptr, allow_ptr ? 1U : 0U);
        cfg.insecure_skip_verify = insecure ? 1 : 0;
        if (token != nullptr && token[0] != '\0') {
            std::snprintf(cfg.bearer_token, sizeof(cfg.bearer_token), "%s", token);
        }
    }

    ~CfgGuard() {
        cis_cli_memzero(cfg.bearer_token, sizeof(cfg.bearer_token));
    }
};

} // namespace

extern "C" {

void cis_ios_free(char *ptr) {
    if (ptr != nullptr) std::free(ptr);
}

const char *cis_ios_backend_name(void) {
#ifdef CIS_CLI_BACKEND_NAME
    return CIS_CLI_BACKEND_NAME;
#else
    return "tongsuo";
#endif
}

char *cis_ios_auth_directory(
    const char *base_url, const char *allow_host, int insecure,
    const char *login_name, const char *password) {
    std::string user = safe_str(login_name);
    std::string pass = safe_str(password);
    CfgGuard g(base_url, allow_host, insecure, nullptr);
    cis_cli_err_t rc = cis_cli_auth_directory(&g.cfg, user.c_str(), pass.c_str());
    if (!pass.empty()) cis_cli_memzero(&pass[0], pass.size());
    std::string data = rc == CIS_CLI_OK
        ? ("{\"token\":" + jquote(g.cfg.bearer_token) + "}")
        : "{}";
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_fetch_profile(
    const char *base_url, const char *allow_host, int insecure, const char *token) {
    CfgGuard g(base_url, allow_host, insecure, token);
    char *raw = nullptr;
    cis_cli_err_t rc = cis_cli_fetch_profile(&g.cfg, &raw);
    std::string data = (rc == CIS_CLI_OK && raw != nullptr) ? std::string(raw) : "{}";
    std::free(raw);
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_enroll(
    const char *base_url, const char *allow_host, int insecure, const char *token,
    const char *template_code, const char *protocol_role, const char *cert_type,
    const char *device_uuid, const char *network_code, int validity_days,
    const char *idempotency_key, int is_wapi1, const char *out_dir,
    const char *client_device_id, const char *client_device_name, const char *client_platform) {
    CfgGuard g(base_url, allow_host, insecure, token);
    std::string tpl = safe_str(template_code);
    std::string role = safe_str(protocol_role);
    std::string ctype = safe_str(cert_type);
    std::string dev = safe_str(device_uuid);
    std::string net = safe_str(network_code);
    std::string idem = safe_str(idempotency_key);
    std::string dir = safe_str(out_dir);
    std::string cli_id = safe_str(client_device_id);
    std::string cli_name = safe_str(client_device_name);
    std::string cli_plat = safe_str(client_platform);

    cis_cli_enroll_req_t req = {};
    req.template_code = tpl.c_str();
    req.protocol_role = role.empty() ? "REQ" : role.c_str();
    req.certificate_type = ctype.empty() ? "PERSONAL" : ctype.c_str();
    req.device_uuid = dev.c_str();
    req.network_code = net.c_str();
    req.validity_days = validity_days > 0 ? (uint32_t)validity_days : 365U;
    req.idempotency_key = idem.c_str();
    req.suite = is_wapi1 ? CIS_CLI_SUITE_WAPI192 : CIS_CLI_SUITE_SM2;
    req.out_dir = dir.c_str();
    req.client_device_id = cli_id.empty() ? nullptr : cli_id.c_str();
    req.client_device_name = cli_name.empty() ? nullptr : cli_name.c_str();
    req.client_platform = cli_plat.empty() ? "IOS" : cli_plat.c_str();

    cis_cli_enroll_res_t res = {};
    cis_cli_err_t rc = cis_cli_enroll(&g.cfg, &req, &res);
    std::string data =
        "{\"application_id\":" + jquote(res.application_id) +
        ",\"state\":" + jquote(res.state) +
        ",\"reason_code\":" + jquote(res.reason_code) +
        ",\"pubkey_fp\":" + jquote(res.pubkey_fp) +
        ",\"replayed\":" + std::string(res.replayed ? "true" : "false") + "}";
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_download_bundle(
    const char *base_url, const char *allow_host, int insecure, const char *token,
    const char *application_id, const char *ticket, const char *bundle_mode,
    const char *key_path, const char *out_dir) {
    CfgGuard g(base_url, allow_host, insecure, token);
    std::string app_id = safe_str(application_id);
    std::string tkt = safe_str(ticket);
    std::string bmode = safe_str(bundle_mode);
    std::string kpath = safe_str(key_path);
    std::string dir = safe_str(out_dir);

    cis_cli_err_t rc = cis_cli_download_bundle_ex(
        &g.cfg, app_id.c_str(),
        tkt.empty() ? nullptr : tkt.c_str(),
        bmode.empty() ? "USER_AS" : bmode.c_str(),
        kpath.empty() ? nullptr : kpath.c_str(),
        dir.c_str());
    return make_reply(rc, g.cfg.last_http_status,
                      "{\"out_dir\":" + jquote(dir) + "}", g.cfg.last_error);
}

char *cis_ios_list_certs(
    const char *base_url, const char *allow_host, int insecure, const char *token,
    const char *state, const char *network_code, int limit) {
    CfgGuard g(base_url, allow_host, insecure, token);
    std::string st = safe_str(state);
    std::string net = safe_str(network_code);
    char *raw = nullptr;
    cis_cli_err_t rc = cis_cli_list_certificates(
        &g.cfg, st.empty() ? "ACTIVE" : st.c_str(),
        net.c_str(), limit > 0 ? (uint32_t)limit : 20U, &raw);
    std::string data = (rc == CIS_CLI_OK && raw != nullptr) ? std::string(raw) : "{}";
    std::free(raw);
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_fetch_as_certs(
    const char *base_url, const char *allow_host, int insecure, const char *token,
    const char *network_code, const char *protocol_family, const char *as_mode,
    int include_ca, const char *out_dir) {
    CfgGuard g(base_url, allow_host, insecure, token);
    std::string net = safe_str(network_code);
    std::string proto = safe_str(protocol_family);
    std::string mode = safe_str(as_mode);
    std::string dir = safe_str(out_dir);
    char *raw = nullptr;
    cis_cli_err_t rc = cis_cli_fetch_as_certs_ex(
        &g.cfg, net.c_str(), proto.empty() ? nullptr : proto.c_str(),
        mode.c_str(), include_ca ? 1 : 0, dir.c_str(), &raw);
    std::string data = (rc == CIS_CLI_OK && raw != nullptr)
        ? ("{\"out_dir\":" + jquote(dir) + ",\"payload\":" + std::string(raw) + "}")
        : "{}";
    std::free(raw);
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_get_scan_meta(
    const char *base_url, const char *allow_host, int insecure, const char *upload_token) {
    CfgGuard g(base_url, allow_host, insecure, nullptr);
    char *raw = nullptr;
    cis_cli_err_t rc = cis_cli_get_scan_meta(&g.cfg, upload_token ? upload_token : "", &raw);
    std::string data = (rc == CIS_CLI_OK && raw != nullptr) ? std::string(raw) : "{}";
    std::free(raw);
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_scan_p10_upload(
    const char *base_url, const char *allow_host, int insecure,
    const char *upload_token, int is_wapi1, const char *out_dir) {
    CfgGuard g(base_url, allow_host, insecure, nullptr);
    std::string utok = safe_str(upload_token);
    std::string dir = safe_str(out_dir);
    cis_cli_scan_p10_res_t res = {};
    cis_cli_err_t rc = cis_cli_scan_p10_upload(
        &g.cfg, utok.c_str(), is_wapi1 ? CIS_CLI_SUITE_WAPI192 : CIS_CLI_SUITE_SM2,
        dir.c_str(), &res);
    std::string data =
        "{\"upload_token\":" + jquote(utok) +
        ",\"voucher_id\":" + jquote(res.voucher_id) +
        ",\"state\":" + jquote(res.state) +
        ",\"pubkey_fp\":" + jquote(res.pubkey_fp) +
        ",\"download_ticket\":" + jquote(res.download_ticket) +
        ",\"out_dir\":" + jquote(dir) + "}";
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_poll_scan_result(
    const char *base_url, const char *allow_host, int insecure,
    const char *upload_token, const char *ticket) {
    CfgGuard g(base_url, allow_host, insecure, nullptr);
    char *raw = nullptr;
    cis_cli_err_t rc = cis_cli_poll_scan_result(
        &g.cfg, upload_token ? upload_token : "", ticket ? ticket : "", &raw);
    std::string data = (rc == CIS_CLI_OK && raw != nullptr) ? std::string(raw) : "{}";
    std::free(raw);
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_get_voucher_meta(
    const char *base_url, const char *allow_host, int insecure, const char *voucher_token) {
    CfgGuard g(base_url, allow_host, insecure, nullptr);
    char *raw = nullptr;
    cis_cli_err_t rc = cis_cli_get_voucher_meta(&g.cfg, voucher_token ? voucher_token : "", &raw);
    std::string data = (rc == CIS_CLI_OK && raw != nullptr) ? std::string(raw) : "{}";
    std::free(raw);
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_redeem_voucher(
    const char *base_url, const char *allow_host, int insecure,
    const char *voucher_token, const char *verify_code, const char *phone_last4,
    int use_p12, const char *p12_passphrase, int is_wapi1, const char *out_dir) {
    CfgGuard g(base_url, allow_host, insecure, nullptr);
    std::string vtok = safe_str(voucher_token);
    std::string code = safe_str(verify_code);
    std::string last4 = safe_str(phone_last4);
    std::string p12_pass = safe_str(p12_passphrase);
    std::string dir = safe_str(out_dir);

    cis_cli_redeem_req_t req = {};
    req.voucher_token = vtok.c_str();
    req.verify_code = code.c_str();
    req.phone_last4 = last4.c_str();
    req.use_p12_mode = use_p12 ? 1 : 0;
    req.p12_passphrase = use_p12 ? p12_pass.c_str() : nullptr;
    req.suite = is_wapi1 ? CIS_CLI_SUITE_WAPI192 : CIS_CLI_SUITE_SM2;
    req.out_dir = dir.c_str();

    cis_cli_redeem_res_t res = {};
    cis_cli_err_t rc = cis_cli_redeem_voucher(&g.cfg, &req, &res);
    if (!p12_pass.empty()) cis_cli_memzero(&p12_pass[0], p12_pass.size());
    std::string data =
        "{\"voucher_id\":" + jquote(res.voucher_id) +
        ",\"application_id\":" + jquote(res.application_id) +
        ",\"state\":" + jquote(res.state) +
        ",\"delivery_mode\":" + jquote(res.delivery_mode) +
        ",\"download_ticket\":" + jquote(res.download_ticket) +
        ",\"pubkey_fp\":" + jquote(res.pubkey_fp) +
        ",\"out_dir\":" + jquote(dir) + "}";
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_renew_certificate(
    const char *base_url, const char *allow_host, int insecure, const char *token,
    const char *certificate_id, const char *old_key_path, const char *out_dir,
    int wipe_old_sign_key, const char *client_device_id,
    const char *client_device_name, const char *client_platform) {
    CfgGuard g(base_url, allow_host, insecure, token);
    std::string cert_id = safe_str(certificate_id);
    std::string old_key = safe_str(old_key_path);
    std::string dir = safe_str(out_dir);
    std::string cli_id = safe_str(client_device_id);
    std::string cli_name = safe_str(client_device_name);
    std::string cli_plat = safe_str(client_platform);

    cis_cli_renew_req_t req = {};
    req.certificate_id = cert_id.c_str();
    req.old_key_path = old_key.c_str();
    req.out_dir = dir.c_str();
    req.wipe_old_sign_key = wipe_old_sign_key ? 1 : 0;
    req.client_device_id = cli_id.empty() ? nullptr : cli_id.c_str();
    req.client_device_name = cli_name.empty() ? nullptr : cli_name.c_str();
    req.client_platform = cli_plat.empty() ? "IOS" : cli_plat.c_str();

    cis_cli_renew_res_t res = {};
    cis_cli_err_t rc = cis_cli_renew_certificate(&g.cfg, &req, &res);
    std::string data =
        "{\"challenge_id\":" + jquote(res.challenge_id) +
        ",\"action\":" + jquote(res.action) +
        ",\"old_certificate_id\":" + jquote(res.old_certificate_id) +
        ",\"new_certificate_id\":" + jquote(res.new_certificate_id) +
        ",\"old_cert_disposition\":" + jquote(res.old_cert_disposition) +
        ",\"old_cert_revoked\":" + std::string(res.old_cert_revoked ? "true" : "false") + "}";
    return make_reply(rc, g.cfg.last_http_status, data, g.cfg.last_error);
}

char *cis_ios_export_p12(
    const char *profile, const char *priv_key_path, const char *user_cert_path,
    const char *const *extra_cert_paths, size_t extra_cert_count,
    const char *passphrase, const char *friendly_name, const char *out_p12_path) {
    char err_buf[256] = {0};
    cis_cli_err_t rc = cis_android_export_p12_file(
        profile ? profile : "GM",
        priv_key_path ? priv_key_path : "",
        user_cert_path ? user_cert_path : "",
        extra_cert_paths, extra_cert_count,
        passphrase ? passphrase : "",
        friendly_name ? friendly_name : "",
        out_p12_path ? out_p12_path : "",
        err_buf, sizeof(err_buf));
    std::string data = rc == CIS_CLI_OK
        ? ("{\"out_path\":" + jquote(safe_str(out_p12_path)) + "}")
        : "{}";
    return make_reply(rc, 0, data, err_buf);
}

} // extern "C"

