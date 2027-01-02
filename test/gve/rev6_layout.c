/* Layout of the real lwIP pbuf, compared with the shim's at start. */
#include "lwip/opt.h"
#include "lwip/pbuf.h"
#define O(f) __builtin_offsetof(struct pbuf, f)
const unsigned long real_layout[] = {
    sizeof(struct pbuf), O(next), O(payload), O(tot_len), O(len),
    O(type_internal), O(flags), O(ref), O(if_idx), O(napi_id),
    sizeof(struct pbuf_custom),
    __builtin_offsetof(struct pbuf_custom, custom_free_function),
    PBUF_RAW, PBUF_RAM, PBUF_REF, PBUF_FLAG_IS_CUSTOM,
    sizeof(((struct pbuf *)0)->ref),
};
