#include <kernel.h>

#include "oci.h"

void oci_klib_ready(void)
{
    oci_mon_start();
    oci_log_start();
}

int init(status_handler complete)
{
    if (!oci_platform_start(sym(oci)))
        return KLIB_INIT_OK;
    if (!oci_mon_init())
        return KLIB_INIT_FAILED;
    if (!oci_log_init())
        return KLIB_INIT_FAILED;
    return KLIB_INIT_OK;
}
