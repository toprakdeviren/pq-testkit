/*
 * src/io.c — Raw binary file I/O and memory hygiene helpers for pqtk CLI.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "pqtk_cli.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Conservative upper bound for in-memory CLI message files (64 MiB). */
#define PQTK_MAX_FILE_BYTES (64u * 1024u * 1024u)

void pqtk_zeroize(void *buf, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

int pqtk_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

int pqtk_read_exact(const char *path, uint8_t *buf, size_t expected_len, const char *label) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "pqtk: error: cannot open %s '%s': %s\n", label, path, strerror(errno));
        return -1;
    }

    size_t total = 0;
    while (total < expected_len) {
        ssize_t n = read(fd, buf + total, expected_len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "pqtk: error: read failed on %s '%s': %s\n", label, path, strerror(errno));
            close(fd);
            return -1;
        }
        if (n == 0) {
            fprintf(stderr, "pqtk: error: %s '%s' is truncated (%zu bytes, expected %zu bytes)\n",
                    label, path, total, expected_len);
            close(fd);
            return -1;
        }
        total += (size_t)n;
    }

    /* Verify no trailing bytes remain. */
    uint8_t extra = 0;
    for (;;) {
        ssize_t n = read(fd, &extra, 1);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n > 0) {
            fprintf(stderr, "pqtk: error: %s '%s' is larger than expected (%zu bytes)\n",
                    label, path, expected_len);
            close(fd);
            return -1;
        }
        if (n < 0) {
            fprintf(stderr, "pqtk: error: read check failed on %s '%s': %s\n",
                    label, path, strerror(errno));
            close(fd);
            return -1;
        }
        break;
    }

    close(fd);
    return 0;
}

int pqtk_read_file(const char *path, uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "pqtk: error: cannot open input '%s': %s\n", path, strerror(errno));
        return -1;
    }

    size_t cap = 4096;
    size_t len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        fprintf(stderr, "pqtk: error: out of memory reading '%s'\n", path);
        close(fd);
        return -1;
    }

    for (;;) {
        if (len == cap) {
            if (cap >= PQTK_MAX_FILE_BYTES) {
                fprintf(stderr, "pqtk: error: input '%s' exceeds maximum supported size (%u bytes)\n",
                        path, PQTK_MAX_FILE_BYTES);
                free(buf);
                close(fd);
                return -1;
            }
            size_t new_cap = cap * 2;
            if (new_cap > PQTK_MAX_FILE_BYTES) {
                new_cap = PQTK_MAX_FILE_BYTES;
            }
            uint8_t *tmp = (uint8_t *)realloc(buf, new_cap);
            if (!tmp) {
                fprintf(stderr, "pqtk: error: out of memory reading '%s'\n", path);
                free(buf);
                close(fd);
                return -1;
            }
            buf = tmp;
            cap = new_cap;
        }

        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "pqtk: error: read failed on '%s': %s\n", path, strerror(errno));
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        len += (size_t)n;
    }

    close(fd);
    *out_buf = buf;
    *out_len = len;
    return 0;
}

int pqtk_write_file(const char *path, const uint8_t *buf, size_t len, int secret) {
    mode_t mode = secret ? (mode_t)0600 : (mode_t)0644;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        fprintf(stderr, "pqtk: error: cannot generate '%s': %s\n", path, strerror(errno));
        return -1;
    }

    /* Enforce restrictive permissions on secret files even if the file already existed. */
    if (secret && fchmod(fd, (mode_t)0600) != 0) {
        fprintf(stderr, "pqtk: error: failed to set 0600 permissions on '%s': %s\n",
                path, strerror(errno));
        close(fd);
        return -1;
    }

    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "pqtk: error: write failed on '%s': %s\n", path, strerror(errno));
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }

    if (close(fd) != 0) {
        fprintf(stderr, "pqtk: error: close failed on '%s': %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}
