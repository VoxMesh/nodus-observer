#if defined(NODUS_ALPHA_HTTPS_BOUNDED) && NODUS_ALPHA_HTTPS_BOUNDED

#include <stddef.h>
#include <string.h>
#include <esp_httpd_priv.h>
#ifdef ESP_PLATFORM
_Static_assert(offsetof(struct httpd_data, hd_td.status) == 84 && THREAD_STOPPED == 3,
               "Unexpected HTTPD stop protocol");
#include "httpd_finish.inc"
#endif

#if defined(ESP_PLATFORM)
_Static_assert(sizeof(httpd_config_t) == 68 && offsetof(httpd_config_t, open_fn) == 56,
               "Unexpected pinned HTTPD configuration layout");
_Static_assert(sizeof(struct httpd_data) == 1776 && offsetof(struct httpd_data, config) == 0
               && offsetof(struct httpd_data, hd_sd_active_count) == 92,
               "Unexpected pinned HTTPD server layout");
_Static_assert(sizeof(struct sock_db) == 200 && offsetof(struct sock_db, fd) == 0
               && offsetof(struct sock_db, handle) == 16
               && offsetof(struct sock_db, send_fn) == 28 && offsetof(struct sock_db, recv_fn) == 32,
               "Unexpected pinned HTTPD session layout");
#endif

// The SDK declares this helper in httpd_sess.c and exports it from its archive.
void httpd_sess_clear_ctx(struct sock_db *session);

esp_err_t __wrap_httpd_sess_new(struct httpd_data *server, int fd)
{
    if (httpd_sess_get(server, fd)) {
        return ESP_FAIL;
    }
    struct sock_db *session = httpd_sess_get_free(server);
    if (!session) {
        return ESP_FAIL;
    }

    memset(session, 0, sizeof(*session));
    session->fd = fd;
    session->handle = server;
    session->send_fn = httpd_default_send;
    session->recv_fn = httpd_default_recv;

    if (server->config.open_fn) {
        const esp_err_t status = server->config.open_fn(server, fd);
        if (status != ESP_OK) {
            // The slot is visible to open_fn, but is not counted until it
            // succeeds. The accepting SDK task still owns the fd on failure.
            httpd_sess_clear_ctx(session);
            memset(session, 0, sizeof(*session));
            session->fd = -1;
            return status;
        }
    }

    ++server->hd_sd_active_count;
    return ESP_OK;
}

#endif
