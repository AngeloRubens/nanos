#ifndef OCI_SIGN_H_
#define OCI_SIGN_H_

struct oci_sign_req {
    sstring method;
    sstring target;
    sstring host;
    sstring date;
    sstring digest;
    sstring content_type;
    sstring content_length;
};

void oci_civil_date(u64 days, u64 *year, u64 *month, u64 *day);
boolean oci_sign_date(buffer dest, u64 secs);
boolean oci_sign_base64(buffer dest, const void *src, bytes len);
boolean oci_sign_headers(buffer dest, struct oci_sign_req *req);
boolean oci_sign_string(buffer dest, struct oci_sign_req *req);
boolean oci_sign_authorization(buffer dest, buffer key_id, buffer headers, buffer sig);
void oci_sign_req_set(tuple req, buffer date, buffer auth, buffer digest, buffer ctype);
void oci_sign_req_free(tuple req);
boolean oci_jwt_exp(heap h, sstring jwt, u64 *exp);
tuple oci_json_parse(heap h, buffer content);
boolean oci_json_u64(const u8 *json, bytes len, sstring name, u64 *val);
boolean oci_err_code_valid(string code);
string oci_err_parse(heap h, buffer body, tuple *obj);

#endif
