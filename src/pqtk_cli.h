#ifndef PQTK_CLI_H
#define PQTK_CLI_H

#include <stddef.h>
#include <stdint.h>

/* Exit codes */
#define PQTK_EXIT_OK    0
#define PQTK_EXIT_FAIL  1
#define PQTK_EXIT_USAGE 2

/* Securely wipe memory (prevents compiler dead-store elimination). */
void pqtk_zeroize(void *buf, size_t len);

/* Constant-time byte equality: returns 1 if equal, 0 otherwise. */
int pqtk_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* OS CSPRNG: fills out[0..len-1]; returns 0 on success, -1 on failure. */
int pqtk_os_randombytes(uint8_t *out, size_t len);

/* Read exact expected byte count from path into caller-provided buf. */
int pqtk_read_exact(const char *path, uint8_t *buf, size_t expected_len, const char *label);

/* Read arbitrary binary file into heap buffer (caller frees). */
int pqtk_read_file(const char *path, uint8_t **out_buf, size_t *out_len);

/* Write raw binary file; secret=1 enforces 0600 permissions, secret=0 uses 0644. */
int pqtk_write_file(const char *path, const uint8_t *buf, size_t len, int secret);

/* Subcommand dispatchers */
int pqtk_cmd_kem(int argc, char **argv);
int pqtk_cmd_sig(int argc, char **argv);

#endif /* PQTK_CLI_H */
