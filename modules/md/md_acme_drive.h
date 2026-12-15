/* Copyright 2019 greenbytes GmbH (https://www.greenbytes.de)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef md_acme_drive_h
#define md_acme_drive_h

#define MD_ACME_DEF_URL         "https://acme-v02.api.letsencrypt.org/directory"

struct apr_array_header_t;
struct md_acme_order_t;
struct md_credentials_t;
struct md_result_t;

typedef struct md_acme_driver_t {
    md_proto_driver_t *driver;
    void *sub_driver;
    
    md_acme_t *acme;
    md_t *md;
    struct apr_array_header_t *domains;
    apr_array_header_t *ca_challenges;
    const char *profile;
    int profile_mandatory;
    
    int complete;
    apr_array_header_t *creds;       /* the new md_credentials_t */

    struct md_credentials_t *cred;   /* credentials currently being processed */ 
    const char *chain_up_link;       /* Link header "up" from last chain retrieval,
                                        needs to be followed */

    struct md_acme_order_t *order;
    apr_interval_time_t authz_monitor_timeout;
    
    const char *csr_der_64;
    apr_interval_time_t cert_poll_timeout;

    /* While a key type with its own CA (MDCertificateAuthorityForKey) is
     * processed, acme and md are replaced by a session with that CA and
     * a copy of md with ca_effective set to it. */
    int key_ca;                      /* != 0 while a key type with its own CA is processed */
    md_acme_t *main_acme;            /* the session with the MD's CA, while key_ca */
    md_t *main_md;                   /* the staged MD, while key_ca */
    const char *acct_fn;             /* file name of the staged account */
    const char *acct_key_fn;         /* file name of the staged account key */

} md_acme_driver_t;

/* File names of an account staged for a key type with its own CA */
#define MD_FN_KEY_ACCOUNT(p, key)   apr_pstrcat((p), "account.", (key), ".json", NULL)
#define MD_FN_KEY_ACCT_KEY(p, key)  apr_pstrcat((p), "account.", (key), ".pem", NULL)

apr_status_t md_acme_drive_set_acct(struct md_proto_driver_t *d, 
                                    struct md_result_t *result);
apr_status_t md_acme_drive_setup_cred_chain(struct md_proto_driver_t *d, 
                                            struct md_result_t *result);
apr_status_t md_acme_drive_cert_poll(struct md_proto_driver_t *d, int only_once);

#endif /* md_acme_drive_h */

