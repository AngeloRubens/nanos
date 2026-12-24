#include <kernel.h>

#include "oci.h"

void oci_klib_ready(void)
{
    oci_mon_start();
}

int init(status_handler complete)
{
    tuple root = get_root_tuple();
    if (!root || !get_tuple(root, sym(oci)))
        return KLIB_INIT_OK;
    if (!oci_mon_init())
        return KLIB_INIT_FAILED;
    oci_platform_start();
    return KLIB_INIT_OK;
}
