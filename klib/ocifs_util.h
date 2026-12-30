#ifndef OCIFS_UTIL_H_
#define OCIFS_UTIL_H_

#define OCIFS_NS_MAX   64

/* Delays between attempts to get the namespace */
#define OCIFS_NS_RETRY_START    seconds(10)
#define OCIFS_NS_RETRY_CAP      seconds(300)

boolean ocifs_ns_valid(sstring ns);
boolean ocifs_uri_encode(buffer dest, sstring src, boolean slash);
boolean ocifs_list_query(buffer dest, sstring prefix, sstring start);
boolean ocifs_rename_body(buffer dest, sstring src, sstring dst);
boolean ocifs_namespace_parse(buffer body, sstring *ns);
boolean ocifs_length_parse(buffer b, u64 *len);
boolean ocifs_last_modified_parse(buffer b, timestamp *ts);
tuple ocifs_list_parse(heap h, buffer body);
string ocifs_list_next(tuple list);
string ocifs_list_entry_name(value e, boolean dirs);
timestamp ocifs_ns_backoff(timestamp delay);
boolean ocifs_label(char *dest, bytes size, buffer bucket, u64 nth);
boolean ocifs_overlay(buffer dest, buffer base, buffer data, u64 offset);

#endif
