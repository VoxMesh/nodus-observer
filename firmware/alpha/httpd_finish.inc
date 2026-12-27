// IDF 4.4.7: the worker checks THREAD_STOPPING after every control dispatch.
// Submit once on success. A full control socket leaves ownership with the caller.
static void finish_on_httpd(void *arg)
{
    struct httpd_data *hd = arg;
    hd->hd_td.status = THREAD_STOPPING;
}

int nodus_httpd_finished(struct httpd_data *hd, int *queued)
{
    const int status = __atomic_load_n(&hd->hd_td.status, __ATOMIC_ACQUIRE);
    if (status == THREAD_STOPPED) {
        // httpd_stop sends an unconditional datagram even after thread exit.
        // Never allow this redundant send to target a newly reused descriptor.
        hd->msg_fd = -1;
        return 1;
    }
    if (!*queued && status == THREAD_RUNNING &&
        httpd_queue_work(hd, finish_on_httpd, hd) == ESP_OK)
        *queued = 1;
    return 0;
}
