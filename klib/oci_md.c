#include <runtime.h>

#include "oci.h"

static boolean oci_md_copy(string src, struct oci_str *dst, sstring field)
{
    dst->len = 0;
    if (!src)
        return true;
    bytes len = buffer_length(src);
    if (len > OCI_FIELD_MAX) {
        msg_err("%s: field %s exceeds %d bytes", func_ss, field, OCI_FIELD_MAX);
        return false;
    }
    runtime_memcpy(dst->data, buffer_ref(src, 0), len);
    dst->len = len;
    return true;
}

static boolean oci_md_extract_fields(tuple obj, struct oci_md *md);

static boolean oci_md_region_valid(struct oci_str *s)
{
    for (bytes i = 0; i < s->len; i++) {
        char c = s->data[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return false;
    }
    return true;
}

static boolean oci_md_extract(tuple obj, struct oci_md *md)
{
    if (!get_string(obj, sym_this("id")))
        return false;
    return oci_md_extract_fields(obj, md) && oci_md_region_valid(&md->region) &&
           oci_md_region_valid(&md->canonical_region);
}

static boolean oci_md_extract_fields(tuple obj, struct oci_md *md)
{
    return oci_md_copy(get_string(obj, sym_this("region")), &md->region, ss("region")) &&
           oci_md_copy(get_string(obj, sym_this("canonicalRegionName")), &md->canonical_region,
                       ss("canonicalRegionName")) &&
           oci_md_copy(get_string(obj, sym_this("compartmentId")), &md->compartment_id,
                       ss("compartmentId")) &&
           oci_md_copy(get_string(obj, sym_this("id")), &md->id, ss("id")) &&
           oci_md_copy(get_string(obj, sym_this("availabilityDomain")),
                       &md->availability_domain, ss("availabilityDomain")) &&
           oci_md_copy(get_string(obj, sym_this("hostname")), &md->hostname, ss("hostname"));
}

closure_function(1, 1, void, oci_md_parsed,
                 tuple *, result,
                 void *v)
{
    if (*bound(result))
        destruct_value(*bound(result), true);
    *bound(result) = v;
}

closure_func_basic(parse_error, void, oci_md_parse_err,
                   string data)
{
    msg_err("%s: failed to parse JSON: %b", func_ss, data);
}

boolean oci_instance_md_parse(heap h, buffer content, struct oci_md *md)
{
    tuple obj = 0;
    parser p = json_parser(h, stack_closure(oci_md_parsed, &obj),
                           stack_closure_func(parse_error, oci_md_parse_err));
    if (p == INVALID_ADDRESS) {
        msg_err("%s: out of memory", func_ss);
        return false;
    }
    p = parser_feed(p, content);
    p = apply(p, CHARACTER_INVALID);
    json_parser_free(p);
    if (!obj)
        return false;
    /* parser only yields objects; kept as a guard */
    boolean ok = is_tuple(obj) && oci_md_extract(obj, md);
    destruct_value(obj, true);
    return ok;
}
