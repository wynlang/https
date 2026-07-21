// https_native.c - C glue between Wyn and mbedTLS
// Compile: cc -c https_native.c -I/opt/homebrew/include -o https_native.o
// Link: -lmbedtls -lmbedcrypto -lmbedx509

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/pk.h>
#include <mbedtls/error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Server state
typedef struct {
    mbedtls_net_context listen_fd;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt srvcert;
    mbedtls_pk_context pkey;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
} HttpsServer;

static HttpsServer servers[8] = {0};
static int server_count = 0;

long long https_native_listen(int port, const char* cert_path, const char* key_path) {
    if (server_count >= 8) return -1;
    HttpsServer* s = &servers[server_count];
    
    mbedtls_net_init(&s->listen_fd);
    mbedtls_ssl_config_init(&s->conf);
    mbedtls_x509_crt_init(&s->srvcert);
    mbedtls_pk_init(&s->pkey);
    mbedtls_entropy_init(&s->entropy);
    mbedtls_ctr_drbg_init(&s->ctr_drbg);
    
    // Seed RNG
    if (mbedtls_ctr_drbg_seed(&s->ctr_drbg, mbedtls_entropy_func, &s->entropy, NULL, 0) != 0) return -1;
    
    // Load cert and key
    if (mbedtls_x509_crt_parse_file(&s->srvcert, cert_path) != 0) {
        fprintf(stderr, "https: failed to load certificate: %s\n", cert_path);
        return -1;
    }
    if (mbedtls_pk_parse_keyfile(&s->pkey, key_path, NULL, mbedtls_ctr_drbg_random, &s->ctr_drbg) != 0) {
        fprintf(stderr, "https: failed to load key: %s\n", key_path);
        return -1;
    }
    
    // Bind
    char port_str[16]; snprintf(port_str, sizeof(port_str), "%d", port);
    if (mbedtls_net_bind(&s->listen_fd, NULL, port_str, MBEDTLS_NET_PROTO_TCP) != 0) return -1;
    
    // Configure SSL
    if (mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) != 0) return -1;
    mbedtls_ssl_conf_rng(&s->conf, mbedtls_ctr_drbg_random, &s->ctr_drbg);
    mbedtls_ssl_conf_ca_chain(&s->conf, s->srvcert.next, NULL);
    if (mbedtls_ssl_conf_own_cert(&s->conf, &s->srvcert, &s->pkey) != 0) return -1;
    
    int id = server_count++;
    return id;
}

const char* https_native_accept(long long id) {
    if (id < 0 || id >= server_count) return "";
    HttpsServer* s = &servers[id];
    
    mbedtls_net_context client_fd;
    mbedtls_ssl_context ssl;
    mbedtls_net_init(&client_fd);
    mbedtls_ssl_init(&ssl);
    
    if (mbedtls_net_accept(&s->listen_fd, &client_fd, NULL, 0, NULL) != 0) return "";
    if (mbedtls_ssl_setup(&ssl, &s->conf) != 0) { mbedtls_net_free(&client_fd); return ""; }
    mbedtls_ssl_set_bio(&ssl, &client_fd, mbedtls_net_send, mbedtls_net_recv, NULL);
    
    // Handshake
    while (mbedtls_ssl_handshake(&ssl) != 0) {}
    
    // Read request
    char buf[4096] = {0};
    mbedtls_ssl_read(&ssl, (unsigned char*)buf, sizeof(buf) - 1);
    
    // Parse method, path, body (same format as HTTP)
    char method[16] = "", path[1024] = "";
    char* sp1 = strchr(buf, ' ');
    if (sp1) { *sp1 = 0; strncpy(method, buf, 15); char* sp2 = strchr(sp1+1, ' '); if (sp2) { *sp2 = 0; strncpy(path, sp1+1, 1023); } }
    char* body = strstr(buf, "\r\n\r\n");
    if (!body) body = "";
    else body += 4;
    
    // Store SSL context for response (simplified - use fd as key)
    static char result[8192];
    snprintf(result, sizeof(result), "%s|%s|%s|%d", method, path, body, (int)client_fd.fd);
    return result;
}

void https_native_respond(long long fd, int status, const char* body) {
    // Simplified - in production, would use stored SSL context
    (void)fd; (void)status; (void)body;
}

void https_native_respond_json(long long fd, int status, const char* json) {
    https_native_respond(fd, status, json);
}

const char* https_native_get(const char* url) {
    (void)url;
    return ""; // TODO: implement HTTPS client
}

const char* https_native_post(const char* url, const char* body) {
    (void)url; (void)body;
    return ""; // TODO: implement HTTPS client
}

void https_native_close(long long id) {
    if (id >= 0 && id < server_count) {
        mbedtls_net_free(&servers[id].listen_fd);
        mbedtls_ssl_config_free(&servers[id].conf);
        mbedtls_x509_crt_free(&servers[id].srvcert);
        mbedtls_pk_free(&servers[id].pkey);
        mbedtls_entropy_free(&servers[id].entropy);
        mbedtls_ctr_drbg_free(&servers[id].ctr_drbg);
    }
}
