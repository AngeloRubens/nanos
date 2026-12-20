# Applies one mutation (by index) to the OCI klib sources; exit 3 if the old text is not unique.
import sys
M = [
 ("klib/oci_log_body.h", "#define OCI_LOG_RECORD_MAX      (4 * OCI_LOG_TEXT_MAX)", "#define OCI_LOG_RECORD_MAX      (OCI_LOG_TEXT_MAX)", ["oci_log_body_test"]),
 ("klib/oci_sign.c", "    oci_sign_buf_free(get(req, sym_this(\"Content-Type\")));", "", ["oci_auth_test"]),
 ("klib/oci_sign.c", "    set(req, sym_this(\"Authorization\"), auth);", "    set(req, sym_this(\"Authorization\"), auth); set(req, sym(Content-Length), auth);", ["oci_auth_test"]),
 ("klib/oci_sign.c", "           oci_sign_put(dest, req->content_length) &&", "           oci_sign_put(dest, ss(\"59\")) &&", ["oci_sign_test"]),
 ("klib/oci_sign.c", "    return c == ' ' || c == '\\t' || c == '\\r' || c == '\\n';", "    return c == ' ';", ["oci_sign_test"]),
 ("klib/oci_sign.c", "if (depth == 1 && (prev ==", "if (depth >= 1 && (prev ==", ["oci_sign_test"]),
 ("klib/oci_sign.c", "json[i] == '.' || ", "", ["oci_sign_test"]),
 ("klib/ocifs_util.c", "    return is_tuple(e) ? get_string(e, sym(name)) : 0;", "    return get_string(e, sym(name));", ["ocifs_util_test"]),
 ("klib/ocifs_util.c", "        return is_string(e) ? (string)e : 0;", "        return (string)e;", ["ocifs_util_test"]),
 ("klib/oci_sign.c", "ss(\"\\ncontent-type: \")", "ss(\"\\ncontent_type: \")", ["oci_sign_test", "oci_auth_test"]),
 ("klib/oci_sign.c", "ss(\"\\n(request-target): \")", "ss(\"\\n(request-target):\")", ["oci_sign_test", "oci_auth_test"]),
 ("klib/oci_sign.c", "ss(\"\\ncontent-length: \")", "ss(\"\\ncontent-len: \")", ["oci_sign_test", "oci_auth_test"]),
 ("klib/oci_sign.c", "(days + 4) % 7", "(days + 3) % 7", ["oci_sign_test"]),
 ("klib/oci_sign.c", "char c = '=';", "char c = '.';", ["oci_sign_test"]),
 ("klib/oci_log_body.c", "if (((u8)s.ptr[i] & 0xc0) == 0x80)", "if (((u8)s.ptr[i] & 0xc0) == 0x40)", ["oci_log_body_test"]),
 ("klib/oci_log_body.c", "b[6] = (b[6] & 0x0f) | 0x40;", "b[6] = (b[6] & 0x0f) | 0x30;", ["oci_log_body_test"]),
 ("klib/oci_log_body.c", "} else if (c < 0x20) {", "} else if (c < 0x09) {", ["oci_log_body_test"]),
 ("klib/oci_log_body.c", "oci_log_put_str(o, isstring(e->data.ptr, oci_log_truncate(e->data)));", "oci_log_put_str(o, e->data);", ["oci_log_body_test"]),
 ("klib/oci_mon_body.c", "u64 y = yoe + era * 400 + (m <= 2);", "u64 y = yoe + era * 400;", ["oci_mon_body_test"]),
 ("klib/oci_mon_body.c", "bytes max = MIN(count, OCI_MON_STREAMS_MAX);", "bytes max = count;", ["oci_mon_body_test"]),
 ("klib/oci_mon_body.c", "} else if (c < 0x20) {", "} else if (c < 0x1f) {", ["oci_mon_body_test"]),
 ("klib/oci_md.c", "sym_this(\"canonicalRegionName\")", "sym_this(\"canonicalRegion\")", ["oci_md_test"]),
 ("klib/oci_md.c", "if (len > OCI_FIELD_MAX) {", "if (len > OCI_FIELD_MAX + 1) {", ["oci_md_test"]),
 ("klib/ocifs_util.c", "c == '_' || c == '-' || c == '.' || c == '~';", "c == '_' || c == '-' || c == '.';", ["ocifs_util_test"]),
 ("klib/ocifs_util.c", "if (slash && c == '/') {", "if (c == '/') {", ["ocifs_util_test"]),
 ("klib/ocifs_util.c", "\"&delimiter=/&limit=1000&fields=name\"", "\"&delimiter=/&limit=1000\"", ["ocifs_util_test"]),
 ("klib/ocifs_util.c", "if (len - start < 2 || p[start] != '\"' || p[len - 1] != '\"')", "if (len - start < 2)", ["ocifs_util_test"]),
 ("klib/ocifs_util.c", "return n > 0 && n <= 19 &&", "return n > 0 && n <= 20 &&", ["ocifs_util_test"]),
 ("klib/ocifs_util.c", "days += day - 1;", "days += day;", ["ocifs_util_test"]),
 ("klib/ocifs_util.c", "sym(nextStartWith)", "sym(nextStart)", ["ocifs_util_test"]),
]
if sys.argv[1] == "count":
    print(len(M)); sys.exit(0)
i = int(sys.argv[1]); f, old, new, tests = M[i]
s = open(f).read()
if s.count(old) != 1:
    print("NOMATCH %d %s count=%d" % (i, f, s.count(old))); sys.exit(3)
open(f, "w").write(s.replace(old, new))
print(" ".join(tests))
