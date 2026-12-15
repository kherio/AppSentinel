// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>

#define SERVER_NAME "am_local_server"
#define JAR_MAIN_CLASS "io.github.muntashirakon.AppManager.server.ServerRunner"
#define TMP_PATH "/data/local/tmp"

/* ---- Minimal SHA-256 (FIPS 180-4) used to verify the jars before they are executed ---- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx;

static const uint32_t K256[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(sha256_ctx *ctx, const uint8_t *data) {
    uint32_t m[64], a, b, c, d, e, f, g, h, t1, t2;
    for (int i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = ((uint32_t) data[j] << 24) | ((uint32_t) data[j + 1] << 16) |
               ((uint32_t) data[j + 2] << 8) | ((uint32_t) data[j + 3]);
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ROTR(m[i - 15], 7) ^ ROTR(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = ROTR(m[i - 2], 17) ^ ROTR(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        t1 = h + (ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + m[i];
        t2 = (ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85; ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a; ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, char out_hex[65]) {
    size_t i = ctx->datalen;
    ctx->bitlen += ctx->datalen * 8;
    ctx->data[i++] = 0x80;
    if (ctx->datalen < 56) {
        while (i < 56) ctx->data[i++] = 0;
    } else {
        while (i < 64) ctx->data[i++] = 0;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    for (int k = 0; k < 8; ++k) ctx->data[63 - k] = (uint8_t) (ctx->bitlen >> (8 * k));
    sha256_transform(ctx, ctx->data);
    static const char hex[] = "0123456789abcdef";
    for (int w = 0; w < 8; ++w) {
        for (int b = 0; b < 4; ++b) {
            uint8_t byte = (uint8_t) (ctx->state[w] >> (24 - 8 * b));
            out_hex[w * 8 + b * 2] = hex[byte >> 4];
            out_hex[w * 8 + b * 2 + 1] = hex[byte & 0xf];
        }
    }
    out_hex[64] = '\0';
}

static int is_sha256_hex(const char *s) {
    if (!s || strlen(s) != 64) return 0;
    for (int i = 0; i < 64; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

int is_safe_string(const char *str) {
    if (!str || str[0] == '\0') {
        return 0;
    }

    // Prevent exactly "." or ".."
    if (strcmp(str, ".") == 0 || strcmp(str, "..") == 0) {
        return 0;
    }

    // Only allow alphanumeric, dot, underscore, and dash
    for (int i = 0; str[i] != '\0'; i++) {
        char c = str[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            // Invalid character found
            return 0;
        }
    }
    // All characters are valid
    return 1;
}

/**
 * Copy src to dst and verify that the bytes written match the expected SHA-256 (lowercase hex).
 * The hash is computed over the data that is actually written to the destination, so the source
 * (which may live on shared storage and be writable by other apps) cannot change after the check.
 */
int copy_file(const char *src, const char *dst, const char *expected_sha256) {
    int fd_src = open(src, O_RDONLY | O_CLOEXEC);
    if (fd_src < 0) {
        return -1;
    }

    // Remove any existing file at destination to prevent symlink following
    unlink(dst);

    int fd_dst = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
    if (fd_dst < 0) {
        close(fd_src);
        return -1;
    }

    sha256_ctx ctx;
    sha256_init(&ctx);
    char buf[BUFSIZ];
    ssize_t n;
    while ((n = read(fd_src, buf, sizeof(buf))) > 0) {
        sha256_update(&ctx, (const uint8_t *) buf, (size_t) n);
        if (write(fd_dst, buf, n) != n) {
            // Write failed
            close(fd_src);
            close(fd_dst);
            unlink(dst);
            return -1;
        }
    }

    close(fd_src);
    close(fd_dst);

    char actual[65];
    sha256_final(&ctx, actual);
    if (n < 0 || strcmp(actual, expected_sha256) != 0) {
        fprintf(stderr, "Warning: checksum mismatch for %s\n", src);
        unlink(dst);
        return -1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 10) {
        fprintf(stderr,
                "USAGE: %s <port> <token> <am_jar_name> <main_jar_name> <app_id> <user_id> <debug(1|0)> "
                "<am_jar_sha256> <main_jar_sha256> [extra_args...]\n",
                argv[0]);
        return 1;
    }

    const char *port = argv[1];
    const char *token = argv[2];
    const char *am_jar_name = argv[3];
    const char *main_jar_name = argv[4];
    const char *app_id = argv[5];
    const char *user_id = argv[6];
    const char *debug = argv[7];
    const char *am_jar_sha256 = argv[8];
    const char *main_jar_sha256 = argv[9];
    const char *bgrun = "1";

    // Validate Paths
    if (!is_safe_string(am_jar_name) || !is_safe_string(main_jar_name) || !is_safe_string(app_id) ||
        !is_safe_string(user_id)) {
        fprintf(stderr, "Error! Invalid characters in arguments.\n");
        return 1;
    }

    // Validate the expected checksums
    if (!is_sha256_hex(am_jar_sha256) || !is_sha256_hex(main_jar_sha256)) {
        fprintf(stderr, "Error! Invalid SHA-256 checksum.\n");
        return 1;
    }

    // Validate debug and bgrun
    if ((strcmp(debug, "0") != 0 && strcmp(debug, "1") != 0)) {
        fprintf(stderr, "Error! debug must be either 0 or 1.\n");
        return 1;
    }

    // /data/local/tmp/am.jar
    char exec_jar_path[512];
    if (snprintf(exec_jar_path, sizeof(exec_jar_path), "%s/%s", TMP_PATH, am_jar_name) >=
        sizeof(exec_jar_path)) {
        fprintf(stderr, "Error! Buffer overflow on exec_jar_path.\n");
        return 1;
    }

    // /data/local/tmp/main.jar
    char main_jar_path[512];
    if (snprintf(main_jar_path, sizeof(main_jar_path), "%s/%s", TMP_PATH, main_jar_name) >=
        sizeof(main_jar_path)) {
        fprintf(stderr, "Error! Buffer overflow on main_jar_path.\n");
        return 1;
    }

    // Prioritized list of fallback source paths
    char am_jar_fallbacks[4][512];
    snprintf(am_jar_fallbacks[0], sizeof(am_jar_fallbacks[0]), "/sdcard/Android/data/%s/cache/%s",
             app_id,
             am_jar_name);
    snprintf(am_jar_fallbacks[1], sizeof(am_jar_fallbacks[1]),
             "/storage/emulated/%s/Android/data/%s/cache/%s",
             user_id, app_id, am_jar_name);
    snprintf(am_jar_fallbacks[2], sizeof(am_jar_fallbacks[2]), "/sdcard/AppManager/%s",
             am_jar_name);
    snprintf(am_jar_fallbacks[3], sizeof(am_jar_fallbacks[3]), "/storage/emulated/%s/AppManager/%s",
             user_id,
             am_jar_name);

    char main_jar_fallbacks[4][512];
    snprintf(main_jar_fallbacks[0], sizeof(main_jar_fallbacks[0]), "/sdcard/Android/data/%s/cache/%s",
             app_id,
             main_jar_name);
    snprintf(main_jar_fallbacks[1], sizeof(main_jar_fallbacks[1]),
             "/storage/emulated/%s/Android/data/%s/cache/%s",
             user_id, app_id, main_jar_name);
    snprintf(main_jar_fallbacks[2], sizeof(main_jar_fallbacks[2]), "/sdcard/AppManager/%s",
             main_jar_name);
    snprintf(main_jar_fallbacks[3], sizeof(main_jar_fallbacks[3]), "/storage/emulated/%s/AppManager/%s",
             user_id,
             main_jar_name);

    uid_t uid = getuid();
    gid_t gid = getgid();
    printf("Starting %s as %d:%d...\n", SERVER_NAME, uid, gid);

    // Copy am.jar as /data/local/tmp/am.jar
    const char *resolved_am_jar_path = NULL;
    for (int i = 0; i < 4; i++) {
        if (copy_file(am_jar_fallbacks[i], exec_jar_path, am_jar_sha256) == 0) {
            resolved_am_jar_path = am_jar_fallbacks[i];
            break;
        }
    }
    if (resolved_am_jar_path == NULL) {
        fprintf(stderr, "Error! %s could not be found, copied or verified.\n", am_jar_name);
        return 1;
    }
    // Fix ownership
    if (chown(exec_jar_path, uid, gid) != 0) {
        fprintf(stderr, "Warning: chown failed: %s\n", strerror(errno));
        // Although it failed, still proceed
    }

    // Copy main.jar as /data/local/tmp/main.jar
    const char *resolved_main_jar_path = NULL;
    for (int i = 0; i < 4; i++) {
        if (copy_file(main_jar_fallbacks[i], main_jar_path, main_jar_sha256) == 0) {
            resolved_main_jar_path = main_jar_fallbacks[i];
            break;
        }
    }
    if (resolved_main_jar_path == NULL) {
        fprintf(stderr, "Error! %s could not be found, copied or verified.\n", main_jar_name);
        return 1;
    }
    // Fix ownership
    if (chown(main_jar_path, uid, gid) != 0) {
        fprintf(stderr, "Warning: chown failed: %s\n", strerror(errno));
        // Although it failed, still proceed
    }

    // Build argument for am.jar
    char args_buf[2048];
    if (snprintf(args_buf, sizeof(args_buf), "path:%s,token:%s,app:%s,bgrun:%s,debug:%s",
                 port, token, app_id, bgrun, debug) >= sizeof(args_buf)) {
        fprintf(stderr, "Error! Buffer overflow on args_buf.\n");
        unlink(exec_jar_path);
        return 1;
    }

    printf("Resolved Jar path: %s\n", resolved_am_jar_path);
    printf("Args: %s\n", args_buf);

    // Execute app_process
    if (setenv("CLASSPATH", exec_jar_path, 1) != 0) {
        fprintf(stderr, "Error setting CLASSPATH\n");
        unlink(exec_jar_path);
        return 1;
    }

    int extra_args_count = argc - 10;
    int exec_argc = 6 + extra_args_count;
    char **exec_argv = malloc(sizeof(char *) * exec_argc);
    if (!exec_argv) {
        fprintf(stderr, "Out of memory\n");
        unlink(exec_jar_path);
        return 1;
    }

    exec_argv[0] = "app_process";
    exec_argv[1] = "/system/bin";

    char nice_name_buf[128];
    snprintf(nice_name_buf, sizeof(nice_name_buf), "--nice-name=%s", SERVER_NAME);
    exec_argv[2] = nice_name_buf;

    exec_argv[3] = JAR_MAIN_CLASS;
    exec_argv[4] = args_buf;

    for (int i = 0; i < extra_args_count; i++) {
        exec_argv[5 + i] = argv[10 + i];
    }
    exec_argv[exec_argc - 1] = NULL;

    printf("Local server has started.\n");
    fflush(stdout);

    // Start in the background
    pid_t pid = fork();

    if (pid < 0) {
        fprintf(stderr, "Error! Fork failed: %s\n", strerror(errno));
        unlink(exec_jar_path);
        free(exec_argv);
        return 1;
    }

    if (pid > 0) {
        // Parent process exits successfully
        printf("Local server started successfully (PID: %d).\n", pid);
        free(exec_argv);
        return 0;
    }

    // Detach the background process
    if (setsid() < 0) {
        unlink(exec_jar_path);
        exit(1);
    }

    // Detach from shell
    int null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null_fd >= 0) {
        dup2(null_fd, STDIN_FILENO);
        dup2(null_fd, STDOUT_FILENO);
        dup2(null_fd, STDERR_FILENO);
        if (null_fd > STDERR_FILENO) {
            close(null_fd);
        }
    }

    // Execute local server
    execv("/system/bin/app_process", exec_argv);

    // If execv returns, an error occurred
    fprintf(stderr, "Error! Could not start local server: %s\n", strerror(errno));

    // Cleanup
    unlink(exec_jar_path);
    unlink(main_jar_path);
    free(exec_argv);
    exit(1);
}
