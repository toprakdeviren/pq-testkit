/*
 * src/random.c — Operating-system CSPRNG for the pqtk CLI executable.
 *
 * Strictly separate from tests/test_rng.c. The CLI binary NEVER links the
 * deterministic test RNG; all randomness comes directly from the OS CSPRNG.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "pqtk_cli.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <stdlib.h>
int pqtk_os_randombytes(uint8_t *out, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (!out) {
        return -1;
    }
    arc4random_buf(out, len);
    return 0;
}
#elif defined(__linux__)
#include <sys/random.h>
int pqtk_os_randombytes(uint8_t *out, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (!out) {
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(out + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}
#else
#include <fcntl.h>
#include <unistd.h>
int pqtk_os_randombytes(uint8_t *out, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (!out) {
        return -1;
    }
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, out + done, len - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    return 0;
}
#endif

/* Satisfy PQClean's PQCLEAN_randombytes symbol in the CLI binary via OS CSPRNG. */
int PQCLEAN_randombytes(uint8_t *output, size_t n);
int PQCLEAN_randombytes(uint8_t *output, size_t n) {
    if (pqtk_os_randombytes(output, n) != 0) {
        fprintf(stderr, "pqtk: fatal: OS CSPRNG failure\n");
        abort();
    }
    return 0;
}
