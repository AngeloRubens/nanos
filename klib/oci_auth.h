#ifndef OCI_AUTH_H_
#define OCI_AUTH_H_

boolean oci_auth_ready(void);
void oci_auth_start(status_handler complete);
void oci_auth_refresh(void);
void oci_auth_req_free(tuple req);
status oci_auth_sign(tuple req, sstring method, sstring host, sstring path, buffer body,
                     sstring content_type);

#endif
