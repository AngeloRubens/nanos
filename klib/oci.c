#include <kernel.h>

#include "oci.h"

void oci_klib_ready(void)
{
    oci_mon_start();
    oci_log_start();
}

int init(status_handler complete)
{
    tuple root = get_root_tuple();
    tuple config = root ? get_tuple(root, sym(oci)) : 0;
    if (!config)
        return KLIB_INIT_OK;
    if (!oci_mon_init(config) || !oci_log_init(config))
        return KLIB_INIT_FAILED;
    oci_platform_start();
    return KLIB_INIT_OK;
}
