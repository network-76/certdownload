/*
 * 中文模块说明：iOS 平台 HTTPS 回调接口定义。
 * 由 Swift HttpClientManager 注册同步回调，供纯 C SDK cis_cli_http_request() 调用。
 */
#ifndef CIS_HTTP_IOS_H
#define CIS_HTTP_IOS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* iOS 宿主 HTTP 响应结构体：由 Swift 回调填充并负责在 return 后释放拷贝内存。 */
typedef struct {
    int status;
    char *body;
    char *error;
} cis_ios_http_result_t;

/* Swift 注册的 HTTPS 请求执行回调函数签名。 */
typedef cis_ios_http_result_t (*cis_ios_http_callback_t)(
    void *ctx,
    const char *url,
    const char *method,
    const char *bearer_token,
    const char *extra_header,
    const char *json_body,
    int insecure_skip_verify,
    long timeout_sec);

/* 绑定当前线程的 Swift HTTP 回调与上下文指针。 */
void cis_ios_http_bind(cis_ios_http_callback_t cb, void *ctx);

/* 解绑当前线程的 Swift HTTP 回调。 */
void cis_ios_http_unbind(void);

#ifdef __cplusplus
}
#endif

#endif /* CIS_HTTP_IOS_H */

